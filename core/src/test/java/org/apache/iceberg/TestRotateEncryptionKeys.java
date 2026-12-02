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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.apache.iceberg.RotateEncryptionKeys.KeyRegenerationLevel;
import org.apache.iceberg.encryption.EncryptedKey;
import org.apache.iceberg.encryption.EncryptedOutputFile;
import org.apache.iceberg.encryption.EncryptingFileIO;
import org.apache.iceberg.encryption.EncryptionManager;
import org.apache.iceberg.encryption.EncryptionTestHelpers;
import org.apache.iceberg.encryption.UnitestKMS;
import org.apache.iceberg.exceptions.ValidationException;
import org.apache.iceberg.io.CloseableIterable;
import org.apache.iceberg.io.FileIO;
import org.apache.iceberg.relocated.com.google.common.collect.Lists;
import org.apache.iceberg.relocated.com.google.common.collect.Sets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class TestRotateEncryptionKeys {

  @TempDir private File temp;

  @AfterEach
  void cleanup() {
    TestTables.clearTables();
  }

  @Test
  void keyEncryptionKeyLevelKeepsCurrentSnapshot() {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    Snapshot before = table.currentSnapshot();
    String keyEncryptionKeyBefore = keyEncryptionKeyId(table, before);

    table
        .rotateEncryptionKeys()
        .keyRegenerationLevel(KeyRegenerationLevel.KEY_ENCRYPTION_KEY)
        .commit();

    Snapshot after = table.currentSnapshot();
    assertThat(after.snapshotId()).isEqualTo(before.snapshotId());
    assertThat(after.manifestListLocation()).isEqualTo(before.manifestListLocation());
    assertThat(after.keyId()).isEqualTo(before.keyId());
    assertThat(keyEncryptionKeyId(table, after)).isNotEqualTo(keyEncryptionKeyBefore);
  }

  @Test
  void snapshotKeyLevelKeepsManifests() {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    Snapshot before = table.currentSnapshot();
    String keyEncryptionKeyBefore = keyEncryptionKeyId(table, before);

    table.rotateEncryptionKeys().keyRegenerationLevel(KeyRegenerationLevel.SNAPSHOT_KEY).commit();

    Snapshot after = table.currentSnapshot();
    assertThat(after.snapshotId()).isNotEqualTo(before.snapshotId());
    assertThat(after.operation()).isEqualTo(DataOperations.REPLACE);
    assertThat(after.keyId()).isNotEqualTo(before.keyId());
    assertThat(keyEncryptionKeyId(table, after)).isNotEqualTo(keyEncryptionKeyBefore);
    assertThat(paths(after.allManifests(table.io())))
        .isEqualTo(paths(before.allManifests(table.io())));
  }

  @Test
  void manifestKeyLevelRewritesEveryManifest() throws IOException {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    table.newFastAppend().appendFile(TestBase.FILE_B).commit();
    table.newRowDelta().addDeletes(TestBase.FILE_A_DV).commit();
    Snapshot before = table.currentSnapshot();
    List<ManifestFile> manifestsBefore = before.allManifests(table.io());

    table.rotateEncryptionKeys().commit();

    Snapshot after = table.currentSnapshot();
    List<ManifestFile> manifestsAfter = after.allManifests(table.io());
    assertThat(after.operation()).isEqualTo(DataOperations.REPLACE);
    assertThat(manifestsAfter).hasSameSizeAs(manifestsBefore);
    assertThat(paths(manifestsAfter)).doesNotContainAnyElementsOf(paths(manifestsBefore));
    assertThat(manifestsAfter)
        .map(ManifestFile::keyMetadata)
        .doesNotContainAnyElementsOf(
            manifestsBefore.stream().map(ManifestFile::keyMetadata).toList());
    assertThat(liveEntries(table, manifestsAfter)).isEqualTo(liveEntries(table, manifestsBefore));
  }

  @ParameterizedTest
  @EnumSource(KeyRegenerationLevel.class)
  void laterCommitsUseRotatedKeyEncryptionKey(KeyRegenerationLevel level) {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    List<String> keyEncryptionKeysBefore = keyEncryptionKeyIds(table);

    table.rotateEncryptionKeys().keyRegenerationLevel(level).commit();
    table.newFastAppend().appendFile(TestBase.FILE_B).commit();

    List<String> keyEncryptionKeys = keyEncryptionKeyIds(table);
    assertThat(keyEncryptionKeys).hasSize(keyEncryptionKeysBefore.size() + 1);
    assertThat(keyEncryptionKeyId(table, table.currentSnapshot()))
        .as("Later snapshots must use the key encryption key added last")
        .isEqualTo(keyEncryptionKeys.get(keyEncryptionKeys.size() - 1));
  }

  @Test
  void applyReturnsManifestsCommittedAtManifestKeyLevel() {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    RotateEncryptionKeys rotate = table.rotateEncryptionKeys();

    List<ManifestFile> applied = rotate.apply();
    rotate.commit();

    assertThat(paths(table.currentSnapshot().allManifests(table.io()))).isEqualTo(paths(applied));
  }

  @Test
  void commitRewritesManifestsWrittenForAnOutdatedSnapshot() {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    RotateEncryptionKeys rotate = table.rotateEncryptionKeys();
    List<ManifestFile> outdated = rotate.apply();

    table.newFastAppend().appendFile(TestBase.FILE_B).commit();
    rotate.commit();

    assertThat(table.currentSnapshot().allManifests(table.io())).hasSize(2);
    assertThat(outdated)
        .allSatisfy(manifest -> assertThat(new File(manifest.path())).doesNotExist());
  }

  @Test
  void rotatingTableWithoutSnapshotsAddsKeyEncryptionKey() {
    TestTables.TestTable table = createEncryptedTable();

    table.rotateEncryptionKeys().commit();

    assertThat(table.currentSnapshot()).isNull();
    assertThat(table.ops().current().encryptionKeys()).hasSize(1);
  }

  @Test
  void rotatingUnencryptedTableFails() {
    TestTables.TestTable table =
        TestTables.create(temp, "plain", TestBase.SCHEMA, TestBase.SPEC, 3);

    assertThatThrownBy(() -> table.rotateEncryptionKeys().commit())
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("Cannot rotate the encryption keys of plain: table is not encrypted");
  }

  @ParameterizedTest
  @EnumSource(KeyRegenerationLevel.class)
  void currentSnapshotNoLongerNeedsPreviousKeyEncryptionKey(KeyRegenerationLevel level)
      throws IOException {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    table.newRowDelta().addDeletes(TestBase.FILE_A_DV).commit();
    String previousKeyEncryptionKey = keyEncryptionKeyId(table, table.currentSnapshot());
    assertThatThrownBy(() -> readWithout(table, previousKeyEncryptionKey))
        .as("Reading must need the previous key encryption key before the rotation")
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("Cannot find key encryption key " + previousKeyEncryptionKey);

    table.rotateEncryptionKeys().keyRegenerationLevel(level).commit();

    assertThat(readWithout(table, previousKeyEncryptionKey)).hasSize(2);
  }

  @Test
  void suppliedManifestsReplaceTheDeletedOnes() throws IOException {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    table.newFastAppend().appendFile(TestBase.FILE_B).commit();
    List<ManifestFile> manifestsBefore = table.currentSnapshot().allManifests(table.io());
    RotateEncryptionKeys rotate = table.rotateEncryptionKeys();

    for (ManifestFile manifest : manifestsBefore) {
      rotate.deleteManifest(manifest).addManifest(rewriteWithNewKey(table, manifest));
    }

    rotate.commit();

    List<ManifestFile> manifestsAfter = table.currentSnapshot().allManifests(table.io());
    assertThat(manifestsAfter).hasSameSizeAs(manifestsBefore);
    assertThat(paths(manifestsAfter)).doesNotContainAnyElementsOf(paths(manifestsBefore));
    assertThat(liveEntries(table, manifestsAfter)).isEqualTo(liveEntries(table, manifestsBefore));
  }

  @Test
  void applyRejectsReplacingSomeManifests() throws IOException {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    table.newFastAppend().appendFile(TestBase.FILE_B).commit();
    ManifestFile manifest = table.currentSnapshot().allManifests(table.io()).get(0);

    assertThatThrownBy(
            () ->
                table
                    .rotateEncryptionKeys()
                    .deleteManifest(manifest)
                    .addManifest(rewriteWithNewKey(table, manifest))
                    .apply())
        .isInstanceOf(ValidationException.class)
        .hasMessageEndingWith("is not replaced");
  }

  @Test
  void manifestAddedDuringCommitFailsRotation() {
    TestTables.TestTable table = createEncryptedTable();
    table.newFastAppend().appendFile(TestBase.FILE_A).commit();
    List<String> keyEncryptionKeysBefore = keyEncryptionKeyIds(table);
    ((EncryptedTableOperations) table.ops()).beforeNextCommit =
        () -> table.newFastAppend().appendFile(TestBase.FILE_B).commit();

    assertThatThrownBy(() -> table.rotateEncryptionKeys().commit())
        .isInstanceOf(ValidationException.class)
        .hasMessageEndingWith("is not replaced");

    assertThat(table.currentSnapshot().operation()).isEqualTo(DataOperations.APPEND);
    assertThat(keyEncryptionKeyIds(table)).isEqualTo(keyEncryptionKeysBefore);
  }

  private TestTables.TestTable createEncryptedTable() {
    return TestTables.create(
        temp,
        "encrypted",
        TestBase.SCHEMA,
        TestBase.SPEC,
        SortOrder.unsorted(),
        3,
        new EncryptedTableOperations(temp));
  }

  // creates a new encryption manager on every call, so that only committed keys are available
  private static class EncryptedTableOperations extends TestTables.TestTableOperations {
    private Runnable beforeNextCommit = null;

    private EncryptedTableOperations(File location) {
      super("encrypted", location);
    }

    @Override
    public EncryptionManager encryption() {
      return EncryptionTestHelpers.createEncryptionManager(current().encryptionKeys());
    }

    @Override
    public FileIO io() {
      return EncryptingFileIO.combine(super.io(), encryption());
    }

    @Override
    public void commit(TableMetadata base, TableMetadata metadata) {
      Runnable concurrentCommit = beforeNextCommit;
      this.beforeNextCommit = null;
      if (concurrentCommit != null) {
        concurrentCommit.run();
      }

      super.commit(base, metadata);
    }
  }

  private static List<String> keyEncryptionKeyIds(TestTables.TestTable table) {
    return table.ops().current().encryptionKeys().stream()
        .filter(key -> UnitestKMS.MASTER_KEY_NAME1.equals(key.encryptedById()))
        .map(EncryptedKey::keyId)
        .toList();
  }

  private static String keyEncryptionKeyId(TestTables.TestTable table, Snapshot snapshot) {
    return table.ops().current().encryptionKeys().stream()
        .filter(key -> key.keyId().equals(snapshot.keyId()))
        .map(EncryptedKey::encryptedById)
        .findFirst()
        .orElseThrow();
  }

  private static List<String> readWithout(TestTables.TestTable table, String keyId)
      throws IOException {
    TableMetadata metadata = table.ops().current();
    List<EncryptedKey> keys =
        metadata.encryptionKeys().stream().filter(key -> !key.keyId().equals(keyId)).toList();
    Snapshot snapshot = metadata.currentSnapshot();

    try (FileIO io =
        EncryptingFileIO.combine(
            new TestTables.LocalFileIO(), EncryptionTestHelpers.createEncryptionManager(keys))) {
      List<ManifestFile> manifests =
          ManifestLists.read(
              io.newInputFile(
                  new BaseManifestListFile(snapshot.manifestListLocation(), snapshot.keyId())));
      List<String> files = Lists.newArrayList();
      for (ManifestFile manifest : manifests) {
        try (CloseableIterable<? extends ContentFile<?>> reader =
            manifest.content() == ManifestContent.DATA
                ? ManifestFiles.read(manifest, io, metadata.specsById())
                : ManifestFiles.readDeleteManifest(manifest, io, metadata.specsById())) {
          reader.forEach(file -> files.add(file.location()));
        }
      }

      return files;
    }
  }

  private static Set<String> liveEntries(TestTables.TestTable table, List<ManifestFile> manifests)
      throws IOException {
    Set<String> entries = Sets.newHashSet();
    for (ManifestFile manifest : manifests) {
      try (ManifestReader<?> reader =
              manifest.content() == ManifestContent.DATA
                  ? ManifestFiles.read(manifest, table.io(), table.specs())
                  : ManifestFiles.readDeleteManifest(manifest, table.io(), table.specs());
          CloseableIterable<? extends ManifestEntry<?>> live = reader.liveEntries()) {
        live.forEach(
            entry ->
                entries.add(
                    String.join(
                        ",",
                        entry.file().location(),
                        String.valueOf(entry.snapshotId()),
                        String.valueOf(entry.dataSequenceNumber()),
                        String.valueOf(entry.fileSequenceNumber()))));
      }
    }

    return entries;
  }

  private static ManifestFile rewriteWithNewKey(TestTables.TestTable table, ManifestFile manifest)
      throws IOException {
    EncryptedOutputFile output =
        table
            .ops()
            .encryption()
            .encrypt(
                table
                    .io()
                    .newOutputFile(
                        table.ops().metadataFileLocation(UUID.randomUUID() + "-rotated.avro")));
    ManifestWriter<DataFile> writer = ManifestFiles.write(3, table.spec(), output, null);
    try (ManifestReader<DataFile> reader = ManifestFiles.read(manifest, table.io(), table.specs());
        writer;
        CloseableIterable<ManifestEntry<DataFile>> entries = reader.liveEntries()) {
      entries.forEach(writer::existing);
    }

    return writer.toManifestFile();
  }

  private static List<String> paths(List<ManifestFile> manifests) {
    return manifests.stream().map(ManifestFile::path).collect(Collectors.toList());
  }
}
