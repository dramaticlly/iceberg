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
package org.apache.iceberg.spark.actions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.apache.iceberg.CatalogProperties;
import org.apache.iceberg.DataOperations;
import org.apache.iceberg.HasTableOperations;
import org.apache.iceberg.ManifestContent;
import org.apache.iceberg.ManifestFile;
import org.apache.iceberg.RotateEncryptionKeys.KeyRegenerationLevel;
import org.apache.iceberg.Snapshot;
import org.apache.iceberg.Table;
import org.apache.iceberg.actions.RotateEncryptionKeys;
import org.apache.iceberg.catalog.TableIdentifier;
import org.apache.iceberg.encryption.EncryptedKey;
import org.apache.iceberg.encryption.UnitestKMS;
import org.apache.iceberg.relocated.com.google.common.collect.ImmutableList;
import org.apache.iceberg.relocated.com.google.common.collect.ImmutableMap;
import org.apache.iceberg.relocated.com.google.common.collect.Maps;
import org.apache.iceberg.spark.CatalogTestBase;
import org.apache.iceberg.spark.SparkCatalogConfig;
import org.apache.spark.sql.catalyst.analysis.NoSuchTableException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class TestRotateEncryptionKeysAction extends CatalogTestBase {

  protected static Object[][] parameters() {
    return new Object[][] {
      {
        SparkCatalogConfig.HIVE.catalogName(),
        SparkCatalogConfig.HIVE.implementation(),
        withKms(SparkCatalogConfig.HIVE.properties())
      },
      {
        SparkCatalogConfig.REST.catalogName(),
        SparkCatalogConfig.REST.implementation(),
        withKms(
            ImmutableMap.<String, String>builder()
                .putAll(SparkCatalogConfig.REST.properties())
                .put(CatalogProperties.URI, restCatalog.properties().get(CatalogProperties.URI))
                .build())
      }
    };
  }

  private static Map<String, String> withKms(Map<String, String> properties) {
    Map<String, String> withKms = Maps.newHashMap(properties);
    withKms.put(CatalogProperties.ENCRYPTION_KMS_IMPL, UnitestKMS.class.getCanonicalName());
    return withKms;
  }

  @BeforeEach
  public void createTable() throws NoSuchTableException {
    sql(
        "CREATE TABLE %s (id bigint, data string) USING iceberg TBLPROPERTIES ("
            + "'encryption.key-id'='%s', 'format-version'='3', 'write.delete.mode'='merge-on-read')",
        tableName, UnitestKMS.MASTER_KEY_NAME1);
    // a single data file, so that the delete below is written as a deletion vector
    spark
        .sql("SELECT * FROM VALUES (1L, 'a'), (2L, 'b') AS t(id, data)")
        .coalesce(1)
        .writeTo(tableName)
        .append();
    sql("INSERT INTO %s VALUES (3, 'c')", tableName);
    sql("DELETE FROM %s WHERE id = 1", tableName);
    validationCatalog.initialize(catalogName, catalogConfig);
  }

  @AfterEach
  public void removeTable() {
    sql("DROP TABLE IF EXISTS %s", tableName);
  }

  @Test
  public void manifestKeyLevelRewritesEveryManifestOnce() {
    Table table = validationCatalog.loadTable(tableIdent);
    List<ManifestFile> before = table.currentSnapshot().allManifests(table.io());
    List<Object[]> entriesBefore = liveEntries();

    RotateEncryptionKeys.Result result = SparkActions.get().rotateEncryptionKeys(table).execute();

    table.refresh();
    List<ManifestFile> after = table.currentSnapshot().allManifests(table.io());
    assertThat(before).anyMatch(manifest -> manifest.content() == ManifestContent.DELETES);
    assertThat(result.rewrittenManifestsCount()).isEqualTo(before.size());
    assertThat(after).hasSameSizeAs(before);
    assertThat(paths(after)).doesNotContainAnyElementsOf(paths(before));
    assertEquals("Live entries must be kept", entriesBefore, liveEntries());
    assertEquals("Rows must be unchanged", expectedRows(), rows());
  }

  @Test
  public void snapshotKeyLevelKeepsManifests() {
    Table table = validationCatalog.loadTable(tableIdent);
    Snapshot before = table.currentSnapshot();

    RotateEncryptionKeys.Result result =
        SparkActions.get()
            .rotateEncryptionKeys(table)
            .keyRegenerationLevel(KeyRegenerationLevel.SNAPSHOT_KEY)
            .execute();

    table.refresh();
    Snapshot after = table.currentSnapshot();
    assertThat(result.rewrittenManifestsCount()).isZero();
    assertThat(after.snapshotId()).isNotEqualTo(before.snapshotId());
    assertThat(after.operation()).isEqualTo(DataOperations.REPLACE);
    assertThat(paths(after.allManifests(table.io())))
        .isEqualTo(paths(before.allManifests(table.io())));
    assertEquals("Rows must be unchanged", expectedRows(), rows());
  }

  @Test
  public void keyEncryptionKeyLevelKeepsSnapshot() {
    Table table = validationCatalog.loadTable(tableIdent);
    Snapshot before = table.currentSnapshot();
    String keyEncryptionKeyBefore = keyEncryptionKeyId(table);

    RotateEncryptionKeys.Result result =
        SparkActions.get()
            .rotateEncryptionKeys(table)
            .keyRegenerationLevel(KeyRegenerationLevel.KEY_ENCRYPTION_KEY)
            .execute();

    table.refresh();
    assertThat(result.rewrittenManifestsCount()).isZero();
    assertThat(table.currentSnapshot().snapshotId()).isEqualTo(before.snapshotId());
    assertThat(keyEncryptionKeyId(table)).isNotEqualTo(keyEncryptionKeyBefore);
    assertEquals("Rows must be unchanged", expectedRows(), rows());
  }

  @Test
  public void rotatingUnencryptedTableFails() {
    sql("CREATE TABLE %s_plain (id bigint) USING iceberg", tableName);
    try {
      Table table = validationCatalog.loadTable(tableIdent(tableIdent.name() + "_plain"));

      assertThatThrownBy(() -> SparkActions.get().rotateEncryptionKeys(table).execute())
          .isInstanceOf(IllegalStateException.class)
          .hasMessageEndingWith("table is not encrypted");
    } finally {
      sql("DROP TABLE IF EXISTS %s_plain", tableName);
    }
  }

  private TableIdentifier tableIdent(String name) {
    return TableIdentifier.of(tableIdent.namespace(), name);
  }

  private List<Object[]> expectedRows() {
    return ImmutableList.of(row(2L, "b"), row(3L, "c"));
  }

  private List<Object[]> rows() {
    return sql("SELECT * FROM %s ORDER BY id", tableName);
  }

  private List<Object[]> liveEntries() {
    return sql(
        "SELECT data_file.file_path, snapshot_id, sequence_number, file_sequence_number "
            + "FROM %s.entries WHERE status < 2 ORDER BY data_file.file_path",
        tableName);
  }

  private static String keyEncryptionKeyId(Table table) {
    String manifestListKeyId = table.currentSnapshot().keyId();
    return ((HasTableOperations) table)
        .operations().current().encryptionKeys().stream()
            .filter(key -> key.keyId().equals(manifestListKeyId))
            .map(EncryptedKey::encryptedById)
            .findFirst()
            .orElseThrow();
  }

  private static List<String> paths(List<ManifestFile> manifests) {
    return manifests.stream().map(ManifestFile::path).collect(Collectors.toList());
  }
}
