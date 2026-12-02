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

import static org.apache.iceberg.MetadataTableType.ENTRIES;

import java.io.IOException;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.hadoop.fs.Path;
import org.apache.iceberg.ContentFile;
import org.apache.iceberg.FileFormat;
import org.apache.iceberg.HasTableOperations;
import org.apache.iceberg.ManifestFile;
import org.apache.iceberg.ManifestFiles;
import org.apache.iceberg.ManifestReader;
import org.apache.iceberg.ManifestWriter;
import org.apache.iceberg.PartitionSpec;
import org.apache.iceberg.RotateEncryptionKeys.KeyRegenerationLevel;
import org.apache.iceberg.Snapshot;
import org.apache.iceberg.Table;
import org.apache.iceberg.TableOperations;
import org.apache.iceberg.actions.ImmutableRotateEncryptionKeys;
import org.apache.iceberg.actions.RotateEncryptionKeys;
import org.apache.iceberg.encryption.EncryptedOutputFile;
import org.apache.iceberg.encryption.StandardEncryptionManager;
import org.apache.iceberg.exceptions.CleanableFailure;
import org.apache.iceberg.io.FileIO;
import org.apache.iceberg.relocated.com.google.common.base.Preconditions;
import org.apache.iceberg.relocated.com.google.common.collect.ImmutableList;
import org.apache.iceberg.relocated.com.google.common.collect.Lists;
import org.apache.iceberg.relocated.com.google.common.collect.Maps;
import org.apache.iceberg.spark.JobGroupInfo;
import org.apache.iceberg.spark.source.SerializableTableWithSize;
import org.apache.iceberg.util.Tasks;
import org.apache.spark.api.java.function.MapPartitionsFunction;
import org.apache.spark.broadcast.Broadcast;
import org.apache.spark.sql.Column;
import org.apache.spark.sql.Dataset;
import org.apache.spark.sql.Encoder;
import org.apache.spark.sql.Encoders;
import org.apache.spark.sql.Row;
import org.apache.spark.sql.SparkSession;

/**
 * An action that rotates the encryption keys of a table, rewriting its manifests in a distributed
 * manner when manifest keys are regenerated.
 */
public class RotateEncryptionKeysSparkAction
    extends BaseSparkAction<RotateEncryptionKeysSparkAction> implements RotateEncryptionKeys {

  private static final Encoder<ManifestFile> MANIFEST_ENCODER =
      Encoders.javaSerialization(ManifestFile.class);

  private final Table table;
  private final int formatVersion;
  private final String outputLocation;
  private KeyRegenerationLevel level = KeyRegenerationLevel.MANIFEST_KEY;

  RotateEncryptionKeysSparkAction(SparkSession spark, Table table) {
    super(spark);
    this.table = table;
    TableOperations ops = ((HasTableOperations) table).operations();
    this.formatVersion = ops.current().formatVersion();
    this.outputLocation = new Path(ops.metadataFileLocation("file")).getParent().toString();
  }

  @Override
  protected RotateEncryptionKeysSparkAction self() {
    return this;
  }

  @Override
  public RotateEncryptionKeysSparkAction keyRegenerationLevel(KeyRegenerationLevel newLevel) {
    Preconditions.checkArgument(newLevel != null, "Invalid key regeneration level: null");
    this.level = newLevel;
    return this;
  }

  @Override
  public RotateEncryptionKeys.Result execute() {
    String desc = String.format("Rotating encryption keys of %s (level=%s)", table.name(), level);
    JobGroupInfo info = newJobGroupInfo("ROTATE-ENCRYPTION-KEYS", desc);
    return withJobGroupInfo(info, this::doExecute);
  }

  private RotateEncryptionKeys.Result doExecute() {
    Preconditions.checkState(
        table.encryption() instanceof StandardEncryptionManager,
        "Cannot rotate the encryption keys of %s: table is not encrypted",
        table.name());

    Snapshot snapshot = table.currentSnapshot();
    List<ManifestFile> manifests =
        snapshot != null && level == KeyRegenerationLevel.MANIFEST_KEY
            ? snapshot.allManifests(table.io())
            : ImmutableList.of();
    List<ManifestFile> rewritten = rewriteManifests(manifests);

    org.apache.iceberg.RotateEncryptionKeys rotate =
        table.rotateEncryptionKeys().keyRegenerationLevel(level);
    manifests.forEach(rotate::deleteManifest);
    rewritten.forEach(rotate::addManifest);
    try {
      rotate.commit();
    } catch (RuntimeException e) {
      if (e instanceof CleanableFailure) {
        deleteManifests(table.io(), rewritten);
      }

      throw e;
    }

    return ImmutableRotateEncryptionKeys.Result.builder()
        .rewrittenManifestsCount(rewritten.size())
        .build();
  }

  private List<ManifestFile> rewriteManifests(List<ManifestFile> manifests) {
    if (manifests.isEmpty()) {
      return ImmutableList.of();
    }

    Dataset<Row> manifestDF =
        spark()
            .createDataset(Lists.transform(manifests, ManifestFile::path), Encoders.STRING())
            .toDF("manifest");
    Dataset<Row> entryDF =
        loadMetadataTable(table, ENTRIES)
            .filter("status < 2") // select only live entries
            .selectExpr("input_file_name() as manifest", "snapshot_id", "data_file.file_path");
    Column joinCond = manifestDF.col("manifest").equalTo(entryDF.col("manifest"));

    Map<String, ManifestFile> manifestsByPath = Maps.newHashMap();
    manifests.forEach(manifest -> manifestsByPath.put(manifest.path(), manifest));
    RewriteManifestsFunc rewriteFunc =
        new RewriteManifestsFunc(
            sparkContext().broadcast(SerializableTableWithSize.copyOf(table)),
            manifestsByPath,
            formatVersion,
            outputLocation);

    // repartition by manifest so that each manifest is rewritten into exactly one new manifest
    Dataset<Row> entriesToRewrite = entryDF.join(manifestDF, joinCond, "left_semi");
    return entriesToRewrite
        .repartition(manifests.size(), entriesToRewrite.col("manifest"))
        .mapPartitions(rewriteFunc, MANIFEST_ENCODER)
        .collectAsList();
  }

  private static void deleteManifests(FileIO io, List<ManifestFile> manifests) {
    Tasks.foreach(manifests)
        .suppressFailureWhenFinished()
        .run(manifest -> io.deleteFile(manifest.path()));
  }

  private static class RewriteManifestsFunc implements MapPartitionsFunction<Row, ManifestFile> {
    private final Broadcast<Table> tableBroadcast;
    private final Map<String, ManifestFile> manifestsByPath;
    private final int formatVersion;
    private final String outputLocation;

    RewriteManifestsFunc(
        Broadcast<Table> tableBroadcast,
        Map<String, ManifestFile> manifestsByPath,
        int formatVersion,
        String outputLocation) {
      this.tableBroadcast = tableBroadcast;
      this.manifestsByPath = manifestsByPath;
      this.formatVersion = formatVersion;
      this.outputLocation = outputLocation;
    }

    @Override
    public Iterator<ManifestFile> call(Iterator<Row> rows) throws Exception {
      // the entries metadata table is only used for the snapshot ID of each entry, which manifest
      // readers do not expose
      Map<String, Map<String, Long>> snapshotIdsByManifest = Maps.newHashMap();
      rows.forEachRemaining(
          row ->
              snapshotIdsByManifest
                  .computeIfAbsent(row.getString(0), manifest -> Maps.newHashMap())
                  .put(row.getString(2), row.getLong(1)));

      Table table = tableBroadcast.value();
      List<ManifestFile> rewritten = Lists.newArrayList();
      try {
        for (String path : snapshotIdsByManifest.keySet()) {
          rewritten.add(
              rewriteManifest(table, manifestsByPath.get(path), snapshotIdsByManifest.get(path)));
        }
      } catch (Exception e) {
        // a failed task attempt never returns its manifests to the driver, so delete them here
        deleteManifests(table.io(), rewritten);
        throw e;
      }

      return rewritten.iterator();
    }

    private ManifestFile rewriteManifest(
        Table table, ManifestFile manifest, Map<String, Long> snapshotIds) throws IOException {
      PartitionSpec spec = table.specs().get(manifest.partitionSpecId());
      EncryptedOutputFile outputFile = newOutputFile(table);

      try {
        return switch (manifest.content()) {
          case DATA ->
              copyLiveEntries(
                  ManifestFiles.read(manifest, table.io(), table.specs()),
                  ManifestFiles.write(formatVersion, spec, outputFile, null),
                  snapshotIds);
          case DELETES ->
              copyLiveEntries(
                  ManifestFiles.readDeleteManifest(manifest, table.io(), table.specs()),
                  ManifestFiles.writeDeleteManifest(formatVersion, spec, outputFile, null),
                  snapshotIds);
        };
      } catch (IOException | RuntimeException e) {
        Tasks.foreach(outputFile.encryptingOutputFile().location())
            .suppressFailureWhenFinished()
            .run(table.io()::deleteFile);
        throw e;
      }
    }

    // live entries are kept as existing with their snapshot IDs and sequence numbers, so that the
    // delete files that apply to them still do
    private static <F extends ContentFile<F>> ManifestFile copyLiveEntries(
        ManifestReader<F> reader, ManifestWriter<F> writer, Map<String, Long> snapshotIds)
        throws IOException {
      try (reader;
          writer) {
        for (F file : reader) {
          Long snapshotId = snapshotIds.get(file.location());
          Preconditions.checkState(
              snapshotId != null,
              "Cannot find the snapshot ID of %s in manifest %s",
              file.location(),
              reader.file().location());
          writer.existing(file, snapshotId, file.dataSequenceNumber(), file.fileSequenceNumber());
        }
      }

      return writer.toManifestFile();
    }

    private EncryptedOutputFile newOutputFile(Table table) {
      String fileName = FileFormat.AVRO.addExtension("rotated-m-" + UUID.randomUUID());
      String location = new Path(outputLocation, fileName).toString();
      return table.encryption().encrypt(table.io().newOutputFile(location));
    }
  }
}
