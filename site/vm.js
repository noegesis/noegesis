// Noegesis SPEC-001 Pure-Integer Deterministic Browser VM (Zero-Dependency)
// Decodes canonical .noe binaries, verifies SHA-256 ArchHash & WeightRoot via
// WebCrypto, and executes exact Q16.16 integer inference right in the browser.
(function (root) {
  "use strict";

  const SCALE = 65536;
  const MIN_I32 = -2147483648;
  const MAX_I32 = 2147483647;
  const LN2 = Math.LN2;

  function sat32(x) {
    if (x > MAX_I32) return MAX_I32;
    if (x < MIN_I32) return MIN_I32;
    return x | 0;
  }

  function sat32Big(x) {
    if (x > 2147483647n) return MAX_I32;
    if (x < -2147483648n) return MIN_I32;
    return Number(x) | 0;
  }

  function toHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  async function sha256(bytes) {
    const subtle = (typeof crypto !== "undefined" && crypto.subtle)
      ? crypto.subtle
      : (typeof require !== "undefined" ? require("crypto").webcrypto.subtle : null);
    const buf = await subtle.digest("SHA-256", bytes);
    return new Uint8Array(buf);
  }

  async function domainHash(domain, ...parts) {
    const enc = new TextEncoder().encode(domain);
    let total = enc.length + 1;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    out.set(enc, 0);
    out[enc.length] = 0;
    let off = enc.length + 1;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return sha256(out);
  }

  async function computeMerkleRoot(leaves) {
    if (leaves.length === 0) {
      return domainHash("noegesis/v0/merkle-empty");
    }
    let level = new Array(leaves.length);
    for (let i = 0; i < leaves.length; i++) {
      level[i] = await domainHash("noegesis/v0/merkle-leaf", leaves[i]);
    }
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        if (i + 1 < level.length) {
          next.push(await domainHash("noegesis/v0/merkle-node", level[i], level[i + 1]));
        } else {
          next.push(level[i]);
        }
      }
      level = next;
    }
    return level[0];
  }

  const MAX_BRAIN_NAME_BYTES = 1024;
  const MAX_PROGRAM_BYTES = 4 * 1024 * 1024;
  const MAX_BRAIN_TENSORS = 65536;

  function decodeBrainNOE(arrayBuffer, strictV11 = false) {
    const strict = typeof strictV11 === "object" && strictV11 !== null
      ? Boolean(strictV11.strictV11)
      : Boolean(strictV11);
    const bytes = new Uint8Array(arrayBuffer);
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let off = 0;

    if (bytes.length < 12) throw new Error("Truncated .noe header");
    const magic = new TextDecoder("ascii").decode(bytes.subarray(0, 8));
    if (magic !== "NOEBRAIN") throw new Error("Invalid .noe magic");
    off += 8;

    const version = dv.getUint32(off, false); off += 4;
    if (version === 1) throw new Error("v0 .noe 需要用 noegesis-import 重新编译 (legacy version 1)");
    if (version !== 2) throw new Error("Unsupported .noe version " + version);

    if (off + 4 > bytes.length) throw new Error("Truncated .noe name length");
    const nameLen = dv.getUint32(off, false); off += 4;
    if (nameLen > MAX_BRAIN_NAME_BYTES || nameLen > bytes.length - off) {
      throw new Error("Invalid .noe name length " + nameLen);
    }
    const nameBytes = bytes.subarray(off, off + nameLen);
    if (strict && nameBytes.length >= 3 && nameBytes[0] === 0xef && nameBytes[1] === 0xbb && nameBytes[2] === 0xbf) {
      throw new Error("Brain name must not start with UTF-8 BOM (0xEF 0xBB 0xBF)");
    }
    const name = new TextDecoder("utf-8", { fatal: true }).decode(nameBytes);
    off += nameLen;

    if (off + 4 > bytes.length) throw new Error("Truncated .noe program length");
    const progLen = dv.getUint32(off, false); off += 4;
    if (progLen === 0 || progLen > MAX_PROGRAM_BYTES || progLen > bytes.length - off) {
      throw new Error("Invalid .noe program length " + progLen);
    }
    const progBytes = bytes.slice(off, off + progLen);
    off += progLen;

    // Decode SPEC-001 Program bytecode (strict SPEC-006 §6.1.1 bounds + zero trailing bytes)
    const pdv = new DataView(progBytes.buffer, progBytes.byteOffset, progBytes.byteLength);
    let po = 0;
    if (po + 8 > progBytes.length) throw new Error("Truncated .noe program header");
    const vocabSize = pdv.getUint32(po, false); po += 4;
    const regCount = pdv.getUint32(po, false); po += 4;
    if (regCount * 4 > progBytes.length - po) throw new Error("Truncated .noe program register dims");
    const regDims = [];
    for (let i = 0; i < regCount; i++) {
      regDims.push(pdv.getUint32(po, false)); po += 4;
    }
    if (po + 4 > progBytes.length) throw new Error("Truncated .noe program state count");
    const stateCount = pdv.getUint32(po, false); po += 4;
    if (stateCount * 2 > progBytes.length - po) throw new Error("Truncated .noe program state regs");
    const stateRegs = [];
    for (let i = 0; i < stateCount; i++) {
      stateRegs.push(pdv.getUint16(po, false)); po += 2;
    }
    if (po + 6 > progBytes.length) throw new Error("Truncated .noe program output_reg/inst_count");
    const outputReg = pdv.getUint16(po, false); po += 2;
    const instCount = pdv.getUint32(po, false); po += 4;
    if (instCount * 18 > progBytes.length - po) throw new Error("Truncated .noe program instructions");
    const instructions = [];
    for (let i = 0; i < instCount; i++) {
      const op = pdv.getUint8(po); po += 1;
      const dst = pdv.getUint16(po, false); po += 2;
      const srcA = pdv.getUint16(po, false); po += 2;
      const srcB = pdv.getUint16(po, false); po += 2;
      const weightID = pdv.getUint16(po, false); po += 2;
      const minQ16 = pdv.getInt32(po, true); po += 4;
      const maxQ16 = pdv.getInt32(po, true); po += 4;
      const shift = pdv.getUint8(po); po += 1;
      instructions.push({ op, dst, srcA, srcB, weightID, minQ16, maxQ16, shift });
    }
    if (po !== progBytes.length) {
      throw new Error("Unexpected trailing program bytes in .noe: " + (progBytes.length - po));
    }

    // Decode V2 WeightTensors (with explicit 1-byte SPEC-006 §6.1 TensorFormat)
    if (off + 4 > bytes.length) throw new Error("Truncated .noe tensor count");
    const numTensors = dv.getUint32(off, false); off += 4;
    if (numTensors === 0) {
      throw new Error("Brain must contain at least 1 tensor");
    }
    if (numTensors > MAX_BRAIN_TENSORS || numTensors * 13 > bytes.length - off) {
      throw new Error("Invalid .noe tensor count " + numTensors);
    }
    const tensors = [];
    let totalWeightBytes = 0;
    for (let i = 0; i < numTensors; i++) {
      if (off + 13 > bytes.length) throw new Error("Tensor " + i + " header truncated");
      const rows = dv.getUint32(off, false); off += 4;
      const cols = dv.getUint32(off, false); off += 4;
      const format = dv.getUint8(off); off += 1;
      if (format !== 1 && format !== 2 && format !== 3) {
        throw new Error("Tensor " + i + " has invalid format " + format);
      }
      const valLen = dv.getUint32(off, false); off += 4;
      if (rows === 0 || cols === 0 || valLen === 0 || BigInt(rows) * BigInt(cols) !== BigInt(valLen)) {
        throw new Error("Tensor " + i + " shape mismatch or empty");
      }
      if (strict) {
        if (format === 2 && cols % 9 !== 0) {
          throw new Error("Tensor " + i + " Q8_B32 cols=" + cols + " must be a multiple of 9");
        }
        if (format === 3 && cols % 5 !== 0) {
          throw new Error("Tensor " + i + " Q4_B32 cols=" + cols + " must be a multiple of 5");
        }
      }
      if (valLen * 4 > bytes.length - off) {
        throw new Error("Tensor " + i + " payload truncated");
      }
      const values = new Int32Array(valLen);
      for (let j = 0; j < valLen; j++) {
        values[j] = dv.getInt32(off, true);
        off += 4;
      }
      totalWeightBytes += valLen * 4;
      tensors.push({ rows, cols, format, values });
    }
    if (off !== bytes.length) {
      throw new Error("Unexpected trailing bytes in .noe: " + (bytes.length - off));
    }

    // Compute exact SPEC-001 Gas/Token
    let gasPerToken = 0;
    for (const inst of instructions) {
      const dstDim = regDims[inst.dst];
      if (inst.op === 0x01) gasPerToken += dstDim;
      else if (inst.op === 0x02) gasPerToken += tensors[inst.weightID].rows * tensors[inst.weightID].cols;
      else gasPerToken += dstDim;
    }

    return {
      name,
      byteLength: bytes.length,
      progBytes,
      vocabSize,
      regDims,
      stateRegs,
      outputReg,
      instructions,
      tensors,
      gasPerToken,
      totalWeightBytes
    };
  }

  const WEIGHT_CHUNK_BYTES = 4096;

  async function computeTensorChunkRootV2(values) {
    if (!values || values.length === 0) {
      throw new Error("Empty weight tensor is illegal under WeightRootV2");
    }
    const payload = new Uint8Array(values.length * 4);
    const dv = new DataView(payload.buffer);
    for (let j = 0; j < values.length; j++) {
      dv.setInt32(j * 4, values[j], true);
    }
    const chunkLeaves = [];
    let c = 0;
    for (let off = 0; off < payload.length; off += WEIGHT_CHUNK_BYTES) {
      const end = Math.min(off + WEIGHT_CHUNK_BYTES, payload.length);
      const chunk = payload.subarray(off, end);
      const idxBuf = new Uint8Array(8);
      new DataView(idxBuf.buffer).setBigUint64(0, BigInt(c), false);
      chunkLeaves.push(await domainHash("noegesis/v1/wchunk", idxBuf, chunk));
      c++;
    }
    return computeMerkleRoot(chunkLeaves);
  }

  async function computeTensorLeafV2(idx, t) {
    const fmt = t.format;
    if (fmt !== 1 && fmt !== 2 && fmt !== 3) {
      throw new Error("Invalid tensor format " + fmt);
    }
    if (!t.rows || !t.cols || !t.values || t.values.length === 0 || t.values.length !== t.rows * t.cols) {
      throw new Error("Empty or mismatched tensor " + idx);
    }
    const chunkRoot = await computeTensorChunkRootV2(t.values);
    const byteLen = BigInt(t.values.length) * 4n;
    const hdr = new Uint8Array(21);
    const dv = new DataView(hdr.buffer);
    dv.setUint32(0, idx, false);
    dv.setUint32(4, t.rows, false);
    dv.setUint32(8, t.cols, false);
    dv.setUint8(12, fmt);
    dv.setBigUint64(13, byteLen, false);
    const tensorLeaf = await domainHash("noegesis/v1/tensor", hdr, chunkRoot);
    return { chunkRoot, tensorLeaf };
  }

  async function computeWeightRootV2(tensors) {
    const leaves = [];
    for (let i = 0; i < tensors.length; i++) {
      const { tensorLeaf } = await computeTensorLeafV2(i, tensors[i]);
      leaves.push(tensorLeaf);
    }
    return computeMerkleRoot(leaves);
  }

  async function verifyBrainHashes(brain) {
    const archHash = await domainHash("noegesis/v0/arch", brain.progBytes);
    const weightRoot = await computeWeightRootV2(brain.tensors);
    return {
      archHashHex: toHex(archHash),
      weightRootHex: toHex(weightRoot)
    };
  }

  function stepVM(brain, regs, isState, scratch, tokenID) {
    for (let i = 0; i < regs.length; i++) {
      if (!isState[i]) regs[i].fill(0);
    }
    for (const inst of brain.instructions) {
      const dst = regs[inst.dst];
      switch (inst.op) {
        case 0x01: { // OpEmbedLookup
          const w = brain.tensors[inst.weightID];
          const start = tokenID * w.cols;
          for (let j = 0; j < w.cols; j++) dst[j] = w.values[start + j];
          break;
        }
        case 0x02: { // OpMatVec (exact int64 accumulation via BigInt)
          const w = brain.tensors[inst.weightID];
          const src = regs[inst.srcA];
          const m = w.rows, n = w.cols;
          for (let r = 0; r < m; r++) {
            let acc = 0n;
            const rOff = r * n;
            for (let c = 0; c < n; c++) {
              const s = src[c];
              if (s !== 0) acc += BigInt(w.values[rOff + c]) * BigInt(s);
            }
            scratch[r] = sat32Big(acc >> 16n);
          }
          for (let r = 0; r < m; r++) dst[r] = scratch[r];
          break;
        }
        case 0x03: { // OpAddBias
          const b = brain.tensors[inst.weightID].values;
          for (let j = 0; j < dst.length; j++) dst[j] = sat32(dst[j] + b[j]);
          break;
        }
        case 0x04: { // OpVecAdd
          const a = regs[inst.srcA], b = regs[inst.srcB];
          for (let j = 0; j < dst.length; j++) dst[j] = sat32(a[j] + b[j]);
          break;
        }
        case 0x05: { // OpVecMul
          const a = regs[inst.srcA], b = regs[inst.srcB];
          for (let j = 0; j < dst.length; j++) {
            dst[j] = sat32Big((BigInt(a[j]) * BigInt(b[j])) >> 16n);
          }
          break;
        }
        case 0x06: { // OpReLU
          for (let j = 0; j < dst.length; j++) if (dst[j] < 0) dst[j] = 0;
          break;
        }
        case 0x07: { // OpClamp
          const lo = inst.minQ16, hi = inst.maxQ16;
          for (let j = 0; j < dst.length; j++) {
            if (dst[j] < lo) dst[j] = lo;
            else if (dst[j] > hi) dst[j] = hi;
          }
          break;
        }
        case 0x08: { // OpScaleShift
          const sh = inst.shift;
          for (let j = 0; j < dst.length; j++) dst[j] = dst[j] >> sh;
          break;
        }
        case 0x09: { // OpCopy
          const src = regs[inst.srcA];
          for (let j = 0; j < dst.length; j++) dst[j] = src[j];
          break;
        }
      }
    }
    return regs[brain.outputReg];
  }

  function logitsStats(logitsQ16) {
    let maxQ = logitsQ16[0];
    for (let i = 1; i < logitsQ16.length; i++) {
      if (logitsQ16[i] > maxQ) maxQ = logitsQ16[i];
    }
    const maxF = maxQ / SCALE;
    let sumE = 0;
    const probs = new Float64Array(logitsQ16.length);
    for (let i = 0; i < logitsQ16.length; i++) {
      const e = Math.exp(logitsQ16[i] / SCALE - maxF);
      probs[i] = e;
      sumE += e;
    }
    const logZ = maxF + Math.log(sumE);
    for (let i = 0; i < probs.length; i++) probs[i] /= sumE;
    return { probs, logZ };
  }

  function analyzePrompt(brain, promptStr) {
    const inputBytes = new TextEncoder().encode(promptStr);
    if (inputBytes.length === 0) throw new Error("Empty prompt");

    const regs = brain.regDims.map((d) => new Int32Array(d));
    const isState = new Array(brain.regDims.length).fill(false);
    for (const r of brain.stateRegs) isState[r] = true;
    const maxDim = Math.max(...brain.regDims, brain.vocabSize);
    const scratch = new Int32Array(maxDim);

    const perByte = [];
    let totalNats = 0;
    let lastLogits = null;

    for (let t = 0; t < inputBytes.length; t++) {
      const tok = inputBytes[t];
      lastLogits = stepVM(brain, regs, isState, scratch, tok);
      if (t + 1 < inputBytes.length) {
        const nextTok = inputBytes[t + 1];
        const { probs, logZ } = logitsStats(lastLogits);
        const nats = logZ - lastLogits[nextTok] / SCALE;
        const bpb = nats / LN2;
        totalNats += nats;
        perByte.push({
          byte: nextTok,
          bpb,
          prob: probs[nextTok]
        });
      }
    }

    // Top-5 next-byte predictions after final prompt byte
    const { probs } = logitsStats(lastLogits);
    const ranked = [];
    for (let i = 0; i < lastLogits.length; i++) {
      ranked.push({ byte: i, prob: probs[i], logitQ16: lastLogits[i] });
    }
    ranked.sort((a, b) => b.logitQ16 - a.logitQ16);
    const topNext = ranked.slice(0, 5);

    const steps = Math.max(1, inputBytes.length - 1);
    const avgNats = inputBytes.length > 1 ? totalNats / steps : Math.log(256);
    const avgBpb = avgNats / LN2;

    return {
      firstByte: inputBytes[0],
      perByte,
      promptLossMicroNats: Math.round(avgNats * 1_000_000),
      promptBitsPerByte: avgBpb,
      compressionRatio: 8.0 / Math.max(avgBpb, 0.01),
      gasPerToken: brain.gasPerToken,
      topNext
    };
  }

  const api = { decodeBrainNOE, verifyBrainHashes, analyzePrompt, computeTensorLeafV2, computeWeightRootV2, toHex };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.NoegesisVM = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
