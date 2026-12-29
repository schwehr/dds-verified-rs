// Copyright 2026 Kurt Schwehr & Contributors
// SPDX-License-Identifier: Apache-2.0

import * as path from "node:path";

export interface TakeSample {
  data: Buffer;
  valid: boolean;
}

export interface SetSpeedReply {
  previousSpeed: number;
  remoteEx: number;
  tooFast: boolean;
}

export interface StatSnapshot {
  count: number;
  mean: number;
  min: number;
  max: number;
}

export interface TsnSummary {
  talkers: number;
  listeners: number;
}

interface NativeAddon {
  versionString(): string;
  busCreate(): bigint;
  busDestroy(handle: bigint): void;
  participantCreate(domainId: number, busHandle: bigint, portHint: number): bigint;
  participantDestroy(handle: bigint): void;
  participantDiscover(p1: bigint, p2: bigint): void;
  participantDrive(handle: bigint, sec: number, nanosec: number): number;
  writerCreate(handle: bigint, topic: string, typeName: string, reliable: boolean): number;
  readerCreate(handle: bigint, topic: string, typeName: string, reliable: boolean): number;
  writerWrite(handle: bigint, eid: number, payload: Buffer, sec: number, nanosec: number): bigint;
  readerTake(handle: bigint, eid: number): TakeSample | null;
  sqlFilterEval(expr: string, fieldName: string, value: bigint | number): boolean;
  tsnXmlValidate(xml: string): TsnSummary;
  robotServerCreate(maxSpeed: number): bigint;
  robotServerDestroy(handle: bigint): void;
  robotSetSpeed(handle: bigint, speed: number): SetSpeedReply;
  robotGetSpeed(handle: bigint): number;
  statCreate(periodMs: number): bigint;
  statDestroy(handle: bigint): void;
  statRecord(handle: bigint, value: number): void;
  statSnapshot(handle: bigint): StatSnapshot;
}

// dist/src/index.js -> ../../build/dds_verified_napi.node
// eslint-disable-next-line @typescript-eslint/no-var-requires
const native: NativeAddon = require(path.join(__dirname, "..", "..", "build", "dds_verified_napi.node"));

interface FinalizerToken {
  destroy: (h: bigint) => void;
  handle: bigint;
}

const handleRegistry = new FinalizationRegistry<FinalizerToken>((token) => {
  if (token.handle !== 0n) {
    const h = token.handle;
    token.handle = 0n;
    try {
      token.destroy(h);
    } catch {
      // Ignore already-closed handles during GC cleanup.
    }
  }
});

const DISPOSE_SYMBOL: typeof Symbol.dispose =
  (Symbol as unknown as { dispose?: typeof Symbol.dispose }).dispose ??
  (Symbol.for("nodejs.dispose") as unknown as typeof Symbol.dispose);

function registerHandle(owner: object, handle: bigint, destroy: (h: bigint) => void): FinalizerToken {
  const token: FinalizerToken = { destroy, handle };
  handleRegistry.register(owner, token, owner);
  return token;
}

function closeHandle(owner: object, token: FinalizerToken): void {
  if (token.handle !== 0n) {
    const h = token.handle;
    token.handle = 0n;
    handleRegistry.unregister(owner);
    token.destroy(h);
  }
}

export function versionString(): string {
  return native.versionString();
}

export function sqlFilterEval(expr: string, fieldName: string, value: bigint | number): boolean {
  return native.sqlFilterEval(expr, fieldName, value);
}

export function tsnXmlValidate(xml: string): TsnSummary {
  return native.tsnXmlValidate(xml);
}

export class Bus {
  private readonly token: FinalizerToken;
  constructor() {
    this.token = registerHandle(this, native.busCreate(), native.busDestroy);
  }
  get rawHandle(): bigint {
    if (this.token.handle === 0n) throw new Error("Bus handle is closed");
    return this.token.handle;
  }
  close(): void {
    closeHandle(this, this.token);
  }
  [DISPOSE_SYMBOL](): void {
    this.close();
  }
}

export class Participant {
  private readonly token: FinalizerToken;
  constructor(domainId: number, bus: Bus, portHint: number) {
    this.token = registerHandle(
      this,
      native.participantCreate(domainId, bus.rawHandle, portHint),
      native.participantDestroy,
    );
  }
  get rawHandle(): bigint {
    if (this.token.handle === 0n) throw new Error("Participant handle is closed");
    return this.token.handle;
  }
  discover(remote: Participant): void {
    native.participantDiscover(this.rawHandle, remote.rawHandle);
  }
  drive(sec = 0, nanosec = 0): number {
    return native.participantDrive(this.rawHandle, sec, nanosec);
  }
  createWriter(topic: string, typeName: string, reliable = true): number {
    return native.writerCreate(this.rawHandle, topic, typeName, reliable);
  }
  createReader(topic: string, typeName: string, reliable = true): number {
    return native.readerCreate(this.rawHandle, topic, typeName, reliable);
  }
  write(writerEid: number, payload: Buffer, sec = 0, nanosec = 0): bigint {
    return native.writerWrite(this.rawHandle, writerEid, payload, sec, nanosec);
  }
  take(readerEid: number): TakeSample | null {
    return native.readerTake(this.rawHandle, readerEid);
  }
  close(): void {
    closeHandle(this, this.token);
  }
  [DISPOSE_SYMBOL](): void {
    this.close();
  }
}

export class RobotServer {
  private readonly token: FinalizerToken;
  constructor(maxSpeed: number) {
    this.token = registerHandle(
      this,
      native.robotServerCreate(maxSpeed),
      native.robotServerDestroy,
    );
  }
  private get rawHandle(): bigint {
    if (this.token.handle === 0n) throw new Error("RobotServer handle is closed");
    return this.token.handle;
  }
  setSpeed(speed: number): SetSpeedReply {
    return native.robotSetSpeed(this.rawHandle, speed);
  }
  currentSpeed(): number {
    return native.robotGetSpeed(this.rawHandle);
  }
  close(): void {
    closeHandle(this, this.token);
  }
  [DISPOSE_SYMBOL](): void {
    this.close();
  }
}

export class Int32Stat {
  private readonly token: FinalizerToken;
  constructor(periodMs: number) {
    this.token = registerHandle(
      this,
      native.statCreate(periodMs),
      native.statDestroy,
    );
  }
  private get rawHandle(): bigint {
    if (this.token.handle === 0n) throw new Error("Int32Stat handle is closed");
    return this.token.handle;
  }
  record(value: number): void {
    native.statRecord(this.rawHandle, value);
  }
  snapshot(): StatSnapshot {
    return native.statSnapshot(this.rawHandle);
  }
  close(): void {
    closeHandle(this, this.token);
  }
  [DISPOSE_SYMBOL](): void {
    this.close();
  }
}
