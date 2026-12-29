import test from "node:test";
import assert from "node:assert/strict";
import { isSafeEvidenceFilename } from "../src/security/evidence-filename.js";

test("accepts ordinary and Unicode evidence filenames", () => {
  assert.equal(isSafeEvidenceFilename("network-config.pdf"), true);
  assert.equal(isSafeEvidenceFilename("گزارش-امنیتی.pdf"), true);
  assert.equal(isSafeEvidenceFilename("😀".repeat(255)), true);
});

test("rejects path separators and control characters", () => {
  for (const filename of ["../secret.txt", "folder\\evidence.txt", "bad\u0000name.txt", "line\nfeed.txt", "bad\u0085name.txt"]) {
    assert.equal(isSafeEvidenceFilename(filename), false, JSON.stringify(filename));
  }
});

test("counts Unicode code points and enforces the 255-character limit", () => {
  assert.equal(isSafeEvidenceFilename("😀".repeat(255)), true);
  assert.equal(isSafeEvidenceFilename("😀".repeat(256)), false);
  assert.equal(isSafeEvidenceFilename("   "), false);
});
