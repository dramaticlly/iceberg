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
package org.apache.iceberg;

import static org.apache.iceberg.TableProperties.COMMIT_MAX_RETRY_WAIT_MS;
import static org.apache.iceberg.TableProperties.COMMIT_MAX_RETRY_WAIT_MS_DEFAULT;
import static org.apache.iceberg.TableProperties.COMMIT_MIN_RETRY_WAIT_MS;
import static org.apache.iceberg.TableProperties.COMMIT_MIN_RETRY_WAIT_MS_DEFAULT;
import static org.apache.iceberg.TableProperties.COMMIT_NUM_RETRIES;
import static org.apache.iceberg.TableProperties.COMMIT_NUM_RETRIES_DEFAULT;
import static org.apache.iceberg.TableProperties.COMMIT_TOTAL_RETRY_TIME_MS;
import static org.apache.iceberg.TableProperties.COMMIT_TOTAL_RETRY_TIME_MS_DEFAULT;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.apache.iceberg.encryption.EncryptedOutputFile;
import org.apache.iceberg.encryption.EncryptionManager;
import org.apache.iceberg.encryption.EncryptionUtil;
import org.apache.iceberg.encryption.StandardEncryptionManager;
import org.apache.iceberg.exceptions.CleanableFailure;
import org.apache.iceberg.exceptions.CommitFailedException;
import org.apache.iceberg.exceptions.RuntimeIOException;
import org.apache.iceberg.exceptions.ValidationException;
import org.apache.iceberg.io.CloseableIterable;
import org.apache.iceberg.io.FileIO;
import org.apache.iceberg.io.LocationProvider;
import org.apache.iceberg.metrics.MetricsReporter;
import org.apache.iceberg.relocated.com.google.common.base.Preconditions;
import org.apache.iceberg.relocated.com.google.common.collect.ImmutableList;
import org.apache.iceberg.relocated.com.google.common.collect.Lists;
import org.apache.iceberg.relocated.com.google.common.collect.Sets;
import org.apache.iceberg.util.Tasks;
import org.apache.iceberg.util.ThreadPools;

class BaseRotateEncryptionKeys implements RotateEncryptionKeys {
  private final String tableName;
  private final TableOperations ops;
  private final MetricsReporter reporter;
  private final String commitUUID = UUID.randomUUID().toString();
  private final AtomicInteger manifestCount = new AtomicInteger(0);
  private final Set<ManifestFile> deletedManifests = Sets.newHashSet();
  private final List<ManifestFile> addedManifests = Lists.newArrayList();
  private KeyRegenerationLevel level = KeyRegenerationLevel.MANIFEST_KEY;
  private Snapshot appliedSnapshot = null;
  private List<ManifestFile> rewrittenManifests = null;

  BaseRotateEncryptionKeys(String tableName, TableOperations ops, MetricsReporter reporter) {
    this.tableName = tableName;
    this.ops = ops;
    this.reporter = reporter;
  }

  @Override
  public RotateEncryptionKeys keyRegenerationLevel(KeyRegenerationLevel newLevel) {
    Preconditions.checkArgument(newLevel != null, "Invalid key regeneration level: null");
    this.level = newLevel;
    return this;
  }

  @Override
  public RotateEncryptionKeys deleteManifest(ManifestFile manifest) {
    deletedManifests.add(manifest);
    return this;
  }

  @Override
  public RotateEncryptionKeys addManifest(ManifestFile manifest) {
    addedManifests.add(manifest);
    return this;
  }

  @Override
  public List<ManifestFile> apply() {
    Preconditions.checkState(
        level == KeyRegenerationLevel.MANIFEST_KEY || !replacesManifests(),
        "Cannot replace manifests when the lowest key to regenerate is %s",
        level);

    TableMetadata base = ops.refresh();
    Preconditions.checkState(
        ops.encryption() instanceof StandardEncryptionManager,
        "Cannot rotate the encryption keys of %s: table is not encrypted",
        tableName);

    Snapshot current = base.currentSnapshot();
    if (current == null) {
      this.appliedSnapshot = null;
      return ImmutableList.of();
    }

    if (level != KeyRegenerationLevel.MANIFEST_KEY) {
      this.appliedSnapshot = current;
      return current.allManifests(ops.io());
    }

    if (replacesManifests()) {
      validateReplaced(current, paths(deletedManifests));
      this.appliedSnapshot = current;
      return ImmutableList.copyOf(addedManifests);
    }

    if (appliedSnapshot == null
        || rewrittenManifests == null
        || appliedSnapshot.snapshotId() != current.snapshotId()) {
      deleteRewrittenManifests();
      this.rewrittenManifests = rewriteManifests(base, current);
    }

    this.appliedSnapshot = current;
    return rewrittenManifests;
  }

  @Override
  public void commit() {
    apply();
    Snapshot snapshot = appliedSnapshot;

    if (level == KeyRegenerationLevel.KEY_ENCRYPTION_KEY || snapshot == null) {
      commitKeyEncryptionKey();
      return;
    }

    try {
      commitSnapshot(snapshot);
    } catch (RuntimeException e) {
      if (e instanceof CleanableFailure) {
        deleteRewrittenManifests();
      }

      throw e;
    }
  }

  private void commitKeyEncryptionKey() {
    TableMetadata base = ops.current();
    Tasks.foreach(ops)
        .retry(base.propertyAsInt(COMMIT_NUM_RETRIES, COMMIT_NUM_RETRIES_DEFAULT))
        .exponentialBackoff(
            base.propertyAsInt(COMMIT_MIN_RETRY_WAIT_MS, COMMIT_MIN_RETRY_WAIT_MS_DEFAULT),
            base.propertyAsInt(COMMIT_MAX_RETRY_WAIT_MS, COMMIT_MAX_RETRY_WAIT_MS_DEFAULT),
            base.propertyAsInt(COMMIT_TOTAL_RETRY_TIME_MS, COMMIT_TOTAL_RETRY_TIME_MS_DEFAULT),
            2.0 /* exponential */)
        .onlyRetryOn(CommitFailedException.class)
        .run(
            taskOps -> {
              TableMetadata current = taskOps.refresh();
              taskOps.commit(
                  current, EncryptionUtil.rotateKeyEncryptionKey(current, taskOps.encryption()));
            });
  }

  private void commitSnapshot(Snapshot snapshot) {
    List<ManifestFile> deleted = ImmutableList.of();
    List<ManifestFile> added = ImmutableList.of();
    if (level == KeyRegenerationLevel.MANIFEST_KEY) {
      deleted =
          replacesManifests()
              ? ImmutableList.copyOf(deletedManifests)
              : snapshot.allManifests(ops.io());
      added = replacesManifests() ? addedManifests : rewrittenManifests;
    }

    Set<String> replaced = level == KeyRegenerationLevel.MANIFEST_KEY ? paths(deleted) : null;
    RewriteManifests rewrite =
        new BaseRewriteManifests(tableName, new KeyRotationOperations(replaced))
            .reportWith(reporter);
    deleted.forEach(rewrite::deleteManifest);
    added.forEach(rewrite::addManifest);
    rewrite.commit();
  }

  private void validateReplaced(Snapshot snapshot, Set<String> replaced) {
    for (ManifestFile manifest : snapshot.allManifests(ops.io())) {
      ValidationException.check(
          replaced.contains(manifest.path()),
          "Cannot rotate the encryption keys of %s: manifest %s of snapshot %s is not replaced",
          tableName,
          manifest.path(),
          snapshot.snapshotId());
    }
  }

  private static Set<String> paths(Collection<ManifestFile> manifests) {
    return manifests.stream().map(ManifestFile::path).collect(Collectors.toSet());
  }

  private boolean replacesManifests() {
    return !deletedManifests.isEmpty() || !addedManifests.isEmpty();
  }

  private List<ManifestFile> rewriteManifests(TableMetadata base, Snapshot snapshot) {
    List<ManifestFile> manifests = snapshot.allManifests(ops.io());
    ManifestFile[] rewritten = new ManifestFile[manifests.size()];

    try {
      Tasks.range(rewritten.length)
          .stopOnFailure()
          .throwFailureWhenFinished()
          .executeWith(ThreadPools.getWorkerPool())
          .run(index -> rewritten[index] = rewriteManifest(base, manifests.get(index)));
    } catch (RuntimeException e) {
      deleteManifests(Arrays.stream(rewritten).filter(Objects::nonNull).toList());
      throw e;
    }

    return Arrays.asList(rewritten);
  }

  private ManifestFile rewriteManifest(TableMetadata base, ManifestFile manifest) {
    int formatVersion = base.formatVersion();
    PartitionSpec spec = base.spec(manifest.partitionSpecId());
    EncryptedOutputFile outputFile = newManifestOutputFile(base);

    try {
      return switch (manifest.content()) {
        case DATA ->
            copyLiveEntries(
                ManifestFiles.read(manifest, ops.io(), base.specsById()),
                ManifestFiles.write(formatVersion, spec, outputFile, null));
        case DELETES ->
            copyLiveEntries(
                ManifestFiles.readDeleteManifest(manifest, ops.io(), base.specsById()),
                ManifestFiles.writeDeleteManifest(formatVersion, spec, outputFile, null));
      };
    } catch (RuntimeException e) {
      Tasks.foreach(outputFile.encryptingOutputFile().location())
          .suppressFailureWhenFinished()
          .run(ops.io()::deleteFile);
      throw e;
    }
  }

  // live entries are kept as existing with their snapshot IDs and sequence numbers, so that the
  // delete files that apply to them still do
  private static <F extends ContentFile<F>> ManifestFile copyLiveEntries(
      ManifestReader<F> reader, ManifestWriter<F> writer) {
    try (reader;
        writer;
        CloseableIterable<ManifestEntry<F>> entries = reader.liveEntries()) {
      entries.forEach(writer::existing);
    } catch (IOException e) {
      throw new RuntimeIOException(e, "Failed to rewrite manifest: %s", reader.file().location());
    }

    return writer.toManifestFile();
  }

  private EncryptedOutputFile newManifestOutputFile(TableMetadata base) {
    FileFormat format =
        base.formatVersion() >= TableMetadata.MIN_FORMAT_VERSION_PARQUET_MANIFESTS
            ? FileFormat.PARQUET
            : FileFormat.AVRO;
    String location =
        ops.metadataFileLocation(
            format.addExtension(commitUUID + "-m" + manifestCount.getAndIncrement()));
    return ops.encryption().encrypt(ops.io().newOutputFile(location));
  }

  private void deleteRewrittenManifests() {
    if (rewrittenManifests != null) {
      deleteManifests(rewrittenManifests);
      this.rewrittenManifests = null;
    }
  }

  private void deleteManifests(List<ManifestFile> manifests) {
    Tasks.foreach(manifests)
        .suppressFailureWhenFinished()
        .run(manifest -> ops.io().deleteFile(manifest.path()));
  }

  // Snapshot producers commit the key encryption key that their encryption manager selects along
  // with the snapshot, so a manager with a new key rotates it in the same commit. Replacement is
  // checked on every attempt, since a retry keeps manifests that a concurrent commit added.
  private class KeyRotationOperations implements TableOperations {
    private final EncryptionManager encryption =
        EncryptionUtil.withNewKeyEncryptionKey(ops.encryption());
    private final Set<String> replaced;

    private KeyRotationOperations(Set<String> replaced) {
      this.replaced = replaced;
    }

    @Override
    public TableMetadata current() {
      return ops.current();
    }

    @Override
    public TableMetadata refresh() {
      return ops.refresh();
    }

    @Override
    public void commit(TableMetadata base, TableMetadata metadata) {
      if (replaced != null) {
        validateReplaced(base.currentSnapshot(), replaced);
      }

      ops.commit(base, metadata);
    }

    @Override
    public FileIO io() {
      return ops.io();
    }

    @Override
    public EncryptionManager encryption() {
      return encryption;
    }

    @Override
    public String metadataFileLocation(String fileName) {
      return ops.metadataFileLocation(fileName);
    }

    @Override
    public LocationProvider locationProvider() {
      return ops.locationProvider();
    }

    @Override
    public long newSnapshotId() {
      return ops.newSnapshotId();
    }

    @Override
    public boolean requireStrictCleanup() {
      return ops.requireStrictCleanup();
    }
  }
}
