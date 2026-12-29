// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  Bus,
  Int32Stat,
  Participant,
  RobotServer,
  sqlFilterEval,
  tsnXmlValidate,
  versionString,
} from "../src/index.js";

const TSN_XML =
  '<dds><deployment_library name="D"><deployment name="X"><configuration><tsn>' +
  '<tsn_talker name="T1" stream_name="S1" datawriter_ref="App::DW1">' +
  '<traffic_specification><periodicity><sec>0</sec><nanosec>1000000</nanosec></periodicity>' +
  '<samples_per_period>1</samples_per_period><max_bytes_per_sample>64</max_bytes_per_sample>' +
  '<time_aware><latest_transmit_offset>500000</latest_transmit_offset></time_aware>' +
  '</traffic_specification></tsn_talker>' +
  '<tsn_listener name="L1" stream_name="S1" datareader_ref="App::DR1"/>' +
  '</tsn></configuration></deployment></deployment_library></dds>';

test("TypeScript N-API binding end-to-end", () => {
  assert.ok(versionString().startsWith("dds-verified-rs"));

  const bus = new Bus();
  const p1 = new Participant(4, bus, 7400);
  const p2 = new Participant(4, bus, 7401);
  try {
    const w = p1.createWriter("TsTopic", "TsType", true);
    const r = p2.createReader("TsTopic", "TsType", true);
    p1.discover(p2);
    assert.equal(p1.write(w, Buffer.from("hello-ts"), 1, 0), 1n);
    p1.drive(1, 0);
    p2.drive(1, 0);
    const taken = p2.take(r);
    if (taken === null) {
      throw new Error("Expected sample");
    }
    assert.equal(taken.valid, true);
    assert.equal(taken.data.toString("utf-8"), "hello-ts");
    assert.equal(p2.take(r), null);

    // Reject interior NULs and non-Buffer payloads.
    assert.throws(() => p1.createWriter("Bad\0Topic", "TsType", true));
    assert.throws(() => p1.write(w, "not-a-buffer" as unknown as Buffer, 0, 0));
  } finally {
    p1.close();
    p2.close();
    bus.close();
  }

  assert.equal(sqlFilterEval("temp > 10 AND temp < 50", "temp", 25n), true);
  assert.equal(sqlFilterEval("temp > 10", "temp", 5), false);
  assert.equal(sqlFilterEval("x = 9007199254740993", "x", 9007199254740993n), true);
  assert.throws(() => sqlFilterEval("temp > 10", "temp", "25" as unknown as bigint));

  const tsn = tsnXmlValidate(TSN_XML);
  assert.equal(tsn.talkers, 1);
  assert.equal(tsn.listeners, 1);

  assert.throws(() => new RobotServer(Number.NaN));
  const srv = new RobotServer(10.0);
  try {
    const okRep = srv.setSpeed(5.0);
    assert.equal(okRep.tooFast, false);
    assert.equal(okRep.remoteEx, 0);
    assert.equal(srv.currentSpeed(), 5.0);
    assert.equal(srv.setSpeed(99.0).tooFast, true);
    assert.equal(srv.currentSpeed(), 5.0);
  } finally {
    srv.close();
  }

  const stat = new Int32Stat(250);
  try {
    stat.record(10);
    stat.record(30);
    const snap = stat.snapshot();
    assert.equal(snap.count, 2);
    assert.equal(snap.mean, 20);
    assert.equal(snap.min, 10);
    assert.equal(snap.max, 30);
  } finally {
    stat.close();
  }

  assert.throws(() => stat.snapshot(), /closed/);
});
