/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.iceberg.encryption;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.apache.iceberg.CatalogProperties;
import org.apache.iceberg.ManifestListFile;
import org.apache.iceberg.Snapshot;
import org.apache.iceberg.TableMetadata;
import org.apache.iceberg.TableProperties;
import org.apache.iceberg.common.DynConstructors;
import org.apache.iceberg.io.OutputFile;
import org.apache.iceberg.relocated.com.google.common.base.Preconditions;
import org.apache.iceberg.relocated.com.google.common.collect.ImmutableSet;
import org.apache.iceberg.relocated.com.google.common.collect.Sets;
import org.apache.iceberg.util.ByteBuffers;
import org.apache.iceberg.util.PropertyUtil;

public class EncryptionUtil {
  private static final Set<String> ENCRYPTION_TABLE_PROPERTIES =
      ImmutableSet.<String>builder()
          .add(TableProperties.ENCRYPTION_TABLE_KEY)
          .add(TableProperties.ENCRYPTION_DEK_LENGTH)
          .build();

  private EncryptionUtil() {}

  public static KeyManagementClient createKmsClient(Map<String, String> catalogProperties) {
    String kmsType = catalogProperties.get(CatalogProperties.ENCRYPTION_KMS_TYPE);
    String kmsImpl = catalogProperties.get(CatalogProperties.ENCRYPTION_KMS_IMPL);

    Preconditions.checkArgument(
        kmsType == null || kmsImpl == null,
        "Cannot set both KMS type (%s) and KMS impl (%s)",
        kmsType,
        kmsImpl);

    if (kmsType != null) {
      kmsImpl =
          switch (kmsType.toLowerCase(Locale.ROOT)) {
            case CatalogProperties.ENCRYPTION_KMS_TYPE_AWS ->
                CatalogProperties.ENCRYPTION_KMS_IMPL_AWS;
            case CatalogProperties.ENCRYPTION_KMS_TYPE_AZURE ->
                CatalogProperties.ENCRYPTION_KMS_IMPL_AZURE;
            case CatalogProperties.ENCRYPTION_KMS_TYPE_GCP ->
                CatalogProperties.ENCRYPTION_KMS_IMPL_GCP;
            case CatalogProperties.ENCRYPTION_KMS_TYPE_ALIYUN ->
                CatalogProperties.ENCRYPTION_KMS_IMPL_ALIYUN;
            default -> throw new IllegalStateException("Unsupported KMS type: " + kmsType);
          };
    }

    KeyManagementClient kmsClient;
    DynConstructors.Ctor<KeyManagementClient> ctor;
    try {
      ctor =
          DynConstructors.builder(KeyManagementClient.class)
              .loader(EncryptionUtil.class.getClassLoader())
              .impl(kmsImpl)
              .buildChecked();
    } catch (NoSuchMethodException e) {
      throw new IllegalArgumentException(
          String.format(
              "Cannot initialize KeyManagementClient, missing no-arg constructor for class %s",
              kmsImpl),
          e);
    }

    try {
      kmsClient = ctor.newInstance();
    } catch (ClassCastException e) {
      throw new IllegalArgumentException(
          String.format(
              "Cannot initialize kms client, %s does not implement KeyManagementClient interface",
              kmsImpl),
          e);
    }

    kmsClient.initialize(catalogProperties);

    return kmsClient;
  }

  public static EncryptionManager createEncryptionManager(
      List<EncryptedKey> keys, Map<String, String> tableProperties, KeyManagementClient kmsClient) {
    Preconditions.checkArgument(kmsClient != null, "Invalid KMS client: null");
    String tableKeyId = tableProperties.get(TableProperties.ENCRYPTION_TABLE_KEY);

    if (null == tableKeyId) {
      // Unencrypted table
      return PlaintextEncryptionManager.instance();
    }

    int dataKeyLength =
        PropertyUtil.propertyAsInt(
            tableProperties,
            TableProperties.ENCRYPTION_DEK_LENGTH,
            TableProperties.ENCRYPTION_DEK_LENGTH_DEFAULT);

    Preconditions.checkState(
        dataKeyLength == 16 || dataKeyLength == 24 || dataKeyLength == 32,
        "Invalid data key length: %s (must be 16, 24, or 32)",
        dataKeyLength);

    return new StandardEncryptionManager(keys, tableKeyId, dataKeyLength, kmsClient);
  }

  public static EncryptedOutputFile plainAsEncryptedOutput(OutputFile encryptingOutputFile) {
    return new BaseEncryptedOutputFile(encryptingOutputFile, EncryptionKeyMetadata.empty());
  }

  public static ByteBuffer setFileLength(ByteBuffer keyMetadata, long fileLength) {
    if (keyMetadata == null) {
      return null;
    }

    return StandardKeyMetadata.parse(keyMetadata).copyWithLength(fileLength).buffer();
  }

  /**
   * Decrypt the key metadata for a manifest list.
   *
   * @param manifestList a ManifestListFile
   * @param em the table's EncryptionManager
   * @return a decrypted key metadata buffer
   */
  public static ByteBuffer decryptManifestListKeyMetadata(
      ManifestListFile manifestList, EncryptionManager em) {
    Preconditions.checkState(
        em instanceof StandardEncryptionManager,
        "Snapshot key metadata encryption requires a StandardEncryptionManager");
    return decryptManifestListKeyMetadata(
        manifestList.encryptionKeyID(), (StandardEncryptionManager) em);
  }

  private static ByteBuffer decryptManifestListKeyMetadata(
      String manifestListKeyId, StandardEncryptionManager sem) {
    Map<String, EncryptedKey> encryptionKeys = sem.encryptionKeys();
    EncryptedKey manifestListKey = encryptionKeys.get(manifestListKeyId);
    ByteBuffer encryptedKeyMetadata = manifestListKey.encryptedKeyMetadata();
    String keyEncryptionKeyID = manifestListKey.encryptedById();
    ByteBuffer keyEncryptionKey = sem.encryptedByKey(manifestListKeyId);
    String keyEncryptionKeyTimestamp =
        encryptionKeys
            .get(keyEncryptionKeyID)
            .properties()
            .get(StandardEncryptionManager.KEY_TIMESTAMP);
    Preconditions.checkState(
        keyEncryptionKeyTimestamp != null, "Key encryption key must be timestamped");
    Ciphers.AesGcmDecryptor decryptor =
        new Ciphers.AesGcmDecryptor(ByteBuffers.toByteArray(keyEncryptionKey));
    byte[] keyMetadataBytes = ByteBuffers.toByteArray(encryptedKeyMetadata);

    // Use key encryption key timestamp as AES GCM signature (AAD) of encryption - in order to
    // prevent timestamp tampering attacks
    byte[] decryptedKeyMetadata =
        decryptor.decrypt(
            keyMetadataBytes, keyEncryptionKeyTimestamp.getBytes(StandardCharsets.UTF_8));

    return ByteBuffer.wrap(decryptedKeyMetadata);
  }

  public static Map<String, EncryptedKey> encryptionKeys(EncryptionManager em) {
    Preconditions.checkState(
        em instanceof StandardEncryptionManager,
        "Retrieving encryption keys requires a StandardEncryptionManager");
    StandardEncryptionManager sem = (StandardEncryptionManager) em;
    return sem.encryptionKeys();
  }

  /**
   * Adds a new key encryption key to table metadata and re-wraps the current snapshot's manifest
   * list key under it, so that the current snapshot no longer depends on the previous key
   * encryption key.
   *
   * @param metadata table metadata to update
   * @param em the table's EncryptionManager, created from the same metadata
   * @return updated table metadata
   */
  public static TableMetadata rotateKeyEncryptionKey(TableMetadata metadata, EncryptionManager em) {
    Preconditions.checkArgument(
        em instanceof StandardEncryptionManager,
        "Cannot rotate the key encryption key of an unencrypted table");
    StandardEncryptionManager rotated = ((StandardEncryptionManager) em).withNewKeyEncryptionKey();
    EncryptedKey keyEncryptionKey = rotated.encryptionKeys().get(rotated.keyEncryptionKeyID());
    TableMetadata.Builder builder =
        TableMetadata.buildFrom(metadata).addEncryptionKey(keyEncryptionKey);

    Snapshot current = metadata.currentSnapshot();
    if (current != null && current.keyId() != null) {
      String manifestListKeyId = current.keyId();
      ByteBuffer keyMetadata = decryptManifestListKeyMetadata(manifestListKeyId, rotated);
      ByteBuffer rewrapped =
          encryptManifestListKeyMetadata(
              rotated.unwrapKeyEncryptionKey(keyEncryptionKey.keyId()),
              keyEncryptionKey.properties().get(StandardEncryptionManager.KEY_TIMESTAMP),
              keyMetadata);
      EncryptedKey manifestListKey = rotated.encryptionKeys().get(manifestListKeyId);
      // the snapshot refers to its manifest list key by ID, so the key is replaced under the same
      // ID
      builder
          .removeEncryptionKey(manifestListKeyId)
          .addEncryptionKey(
              new BaseEncryptedKey(
                  manifestListKeyId,
                  rewrapped,
                  keyEncryptionKey.keyId(),
                  manifestListKey.properties()));
    }

    return builder.build();
  }

  /**
   * Returns a copy of the encryption manager that uses a newly created key encryption key.
   *
   * @param em the table's EncryptionManager
   * @return an EncryptionManager that uses a new key encryption key
   */
  public static EncryptionManager withNewKeyEncryptionKey(EncryptionManager em) {
    Preconditions.checkArgument(
        em instanceof StandardEncryptionManager,
        "Cannot create a key encryption key for an unencrypted table");
    return ((StandardEncryptionManager) em).withNewKeyEncryptionKey();
  }

  /**
   * Encrypts the key metadata for a manifest list.
   *
   * @param key key encryption key bytes
   * @param keyTimestamp timestamp of the key encryption key
   * @param mlkMetadata manifest list key metadata
   * @return encrypted key metadata
   */
  static ByteBuffer encryptManifestListKeyMetadata(
      ByteBuffer key, String keyTimestamp, EncryptionKeyMetadata mlkMetadata) {
    return encryptManifestListKeyMetadata(key, keyTimestamp, mlkMetadata.buffer());
  }

  private static ByteBuffer encryptManifestListKeyMetadata(
      ByteBuffer key, String keyTimestamp, ByteBuffer mlkMetadata) {
    Ciphers.AesGcmEncryptor encryptor = new Ciphers.AesGcmEncryptor(ByteBuffers.toByteArray(key));
    byte[] mlkMetadataBytes = ByteBuffers.toByteArray(mlkMetadata);

    // Use key encryption key timestamp as AES GCM signature (AAD) of encryption - in order to
    // prevent timestamp tampering attacks
    byte[] encryptedKeyMetadata =
        encryptor.encrypt(mlkMetadataBytes, keyTimestamp.getBytes(StandardCharsets.UTF_8));

    return ByteBuffer.wrap(encryptedKeyMetadata);
  }

  public static void checkCompatibility(Map<String, String> tableProperties, int formatVersion) {
    if (formatVersion >= 3) {
      return;
    }

    Set<String> encryptionProperties =
        Sets.intersection(ENCRYPTION_TABLE_PROPERTIES, tableProperties.keySet());
    Preconditions.checkArgument(
        encryptionProperties.isEmpty(),
        "Invalid properties for v%s: %s",
        formatVersion,
        encryptionProperties);
  }
}
