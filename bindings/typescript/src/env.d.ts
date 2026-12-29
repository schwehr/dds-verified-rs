// Minimal offline ambient declarations so `tsc --strict` runs with zero network npm packages.
declare function require(id: string): any;
declare const __dirname: string;
declare class Buffer {
  static from(data: string | Uint8Array, encoding?: string): Buffer;
  toString(encoding?: string): string;
  readonly length: number;
  equals(other: Buffer): boolean;
}
interface SymbolConstructor {
  readonly dispose: unique symbol;
}
declare module "node:path" {
  export function join(...parts: string[]): string;
}
declare module "node:assert/strict" {
  export function equal(a: unknown, b: unknown, msg?: string): void;
  export function ok(v: unknown, msg?: string): void;
  export function throws(fn: () => unknown, match?: RegExp): void;
}
declare module "node:test" {
  export function test(name: string, fn: () => void): void;
}
