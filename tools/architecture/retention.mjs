import {spawnSync} from 'node:child_process';
import {createHash, randomUUID} from 'node:crypto';
import {linkSync, renameSync, unlinkSync, closeSync, constants, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, readdirSync, openSync, readFileSync, readSync, realpathSync, writeSync} from 'node:fs';
import {basename, dirname, isAbsolute, relative, resolve, join} from 'node:path';
import {verificationOutcomeRecord} from './verification.mjs';

// Darwin open(2) obtains the flock as part of open, before returning the FD.
// The shared description may be inherited by a descendant using one managed input.
const shared = 0x10;
const exclusive = 0x20;

function flags(lock) {
  if (process.platform !== 'darwin') throw Error('Run generation locks are unavailable on this platform');
  return constants.O_NOFOLLOW | constants.O_NONBLOCK | lock;
}

function identity(fd) {
  const stat = fstatSync(fd, {bigint: true});
  if (!stat.isFile() || stat.nlink !== 1n || (stat.mode & 0o777n) !== 0o600n ||
      stat.uid !== BigInt(process.getuid())) throw Error('Run generation control has changed');
  return {device: String(stat.dev), inode: String(stat.ino)};
}

function generationHeader(id) {
  return Buffer.from('keelume-run-generation/1\n' + id + '\n', 'ascii');
}

// The owner keeps the returned description until it has published the result
// and released its own use. A fresh control is never opened over another file.
export function createRunGeneration(path) {
  if (!isAbsolute(path)) throw Error('Run generation control requires an absolute path');
  const id = randomUUID();
  const fd = openSync(path, flags(shared) | constants.O_RDWR | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    const original = identity(fd);
    const initial = Buffer.concat([generationHeader(id), Buffer.from('O' + '-'.repeat(64) + 'O')]);
    if (writeSync(fd, initial, 0, initial.length, 0) !== initial.length) throw Error('Incomplete run generation control');
    fsyncSync(fd);
    const parent = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try { fsyncSync(parent); } finally { closeSync(parent); }
    return {reference: {path, id, ...original}, fd};
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

// Legacy controls contain only the fixed header, phase, result digest and
// diagnosis byte. Extended controls keep source dispositions in this same
// locked inode. The phase also selects a durable journal tip. Older readers
// refuse the unfamiliar phase and extent.
const generationPhases = ['OSR', 'osr', 'ABC', 'IJK'];
function phaseAt(fd, reference) {
  const offset = generationHeader(reference.id).length;
  const code = readAt(fd, 1, offset).toString('ascii');
  const format = generationPhases.findIndex(phases => phases.includes(code));
  if (format < 0 || format === 0 && fstatSync(fd).size !== offset + 66)
    throw Error('Run generation state is unresolved');
  return {state: generationPhases[0][generationPhases[format].indexOf(code)], format, offset};
}

function writePhase(fd, reference, format, state) {
  const code = generationPhases[format][generationPhases[0].indexOf(state)];
  writeAt(fd, Buffer.from(code), generationHeader(reference.id).length);
  fsyncSync(fd);
}

function openRunGeneration(reference, closing, exclusiveWork, observe) {
  if (!isAbsolute(reference.path) || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(reference.id))
    throw Error('Invalid run generation reference');
  let fd;
  try {
    fd = openSync(reference.path, flags(closing ? exclusive : shared) | (closing ? constants.O_RDWR : constants.O_RDONLY));
  } catch (error) {
    if (error.code === 'EAGAIN' || error.code === 'EWOULDBLOCK') return {status: 'busy'};
    throw error;
  }
  let handedOff = false;
  try {
    const observed = identity(fd);
    if (observed.device !== reference.device || observed.inode !== reference.inode) throw Error('Run generation identity changed');
    const header = generationHeader(reference.id);
    if (fstatSync(fd).size < header.length + 66 || !readAt(fd, header.length, 0).equals(header))
      throw Error('Run generation content changed');
    const {state, format} = phaseAt(fd, reference);
    if (closing) {
      const seal = () => {
        if (state === 'O') writePhase(fd, reference, phaseAt(fd, reference).format, 'S');
      };
      const finish = () => {
        writePhase(fd, reference, phaseAt(fd, reference).format, 'R');
      };
      return exclusiveWork(state, seal, finish, fd);
    }
    if (observe) return observe(state, fd);
    if (state !== 'O') return {status: 'sealed', retired: state === 'R', ...(format ? {native_dispositions: true} : {})};
    handedOff = true;
    return {status: 'acquired', fd};
  } finally {
    if (!handedOff) closeSync(fd);
  }
}

export const acquireRunGeneration = reference => openRunGeneration(reference, false);
export const sealRunGeneration = reference => openRunGeneration(reference, true, (_state, seal) => {
  seal();
  return {status: 'sealed'};
});

function outcomeSlot(reference) {
  return generationHeader(reference.id).length + 1;
}

// Bind the complete intended bytes before changing the public progress file.
// If the process stops midway through final publication, the two originals
// either match on reopening or leave the raw inputs under an unresolved hold.
export function bindRunOutcome(fd, reference, digest) {
  if (!validDigest(digest) || !sameIdentity(identity(fd), reference)) throw Error('Invalid run outcome binding');
  const offset = outcomeSlot(reference);
  const previous = readAt(fd, 64, offset).toString('ascii');
  if (previous !== '-'.repeat(64) && previous !== digest) throw Error('Run generation already binds a different outcome');
  writeAt(fd, Buffer.from(digest, 'ascii'), offset);
  fsyncSync(fd);
}

function readBoundOutcome(fd,reference,digest) {
  if (!sameIdentity(identity(fd), reference)) throw Error('Run generation identity changed');
  const header = generationHeader(reference.id);
  if (!readAt(fd, header.length, 0).equals(header)) throw Error('Run generation control changed');
  const offset = outcomeSlot(reference);
  if (readAt(fd, 64, offset).toString('ascii') !== digest) throw Error('Run result is unpublished or differs from its original intent');
  return offset + 64;
}

function diagnosisState(reference, digest, affirmative) {
  // Closure can be acknowledged while a raw reader holds its own shared FD.
  // Every valid closer of this generation writes the same byte for the same
  // fixed outcome. Exclusive admission/retirement remains independent.
  const fd = openSync(reference.path, flags(shared) | (affirmative ? constants.O_RDWR : constants.O_RDONLY));
  try {
    const position = readBoundOutcome(fd,reference,digest);
    const state = readAt(fd, 1, position).toString('ascii');
    if (state !== 'O' && state !== 'C') throw Error('Diagnosis state is unresolved');
    if (affirmative) {
      writeAt(fd, Buffer.from('C'), position);
      fsyncSync(fd);
      return true;
    }
    return state === 'C';
  } finally { closeSync(fd); }
}

const frameFileName = 'parser-inputs.bin';
const fileDigest = bytes => createHash('sha256').update(bytes).digest('hex');
const frameHeader = id => Buffer.from('keelume-parser-inputs/1\n' + id + '\n', 'ascii');
const frameLabel = frame => Buffer.from(JSON.stringify([frame.name, frame.length, frame.digest]) + '\n');
const validDigest = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const sameIdentity = (observed, reference) => observed.device === reference.device && observed.inode === reference.inode;

export function directoryIdentity(path) {
  if (!isAbsolute(path) || realpathSync(path) !== path) throw Error('Parser input directory was redirected');
  const stat = lstatSync(path, {bigint: true});
  if (!stat.isDirectory() || (stat.mode & 0o777n) !== 0o700n || stat.uid !== BigInt(process.getuid()))
    throw Error('Parser input directory ownership changed');
  return {device: String(stat.dev), inode: String(stat.ino)};
}

function writeAt(fd, bytes, position) {
  let written = 0;
  while (written < bytes.length) {
    const count = writeSync(fd, bytes, written, bytes.length - written, position + written);
    if (count === 0) throw Error('Parser input write made no progress');
    written += count;
  }
}

function readAt(fd, length, position) {
  const bytes = Buffer.alloc(length);
  let read = 0;
  while (read < bytes.length) {
    const count = readSync(fd, bytes, read, bytes.length - read, position + read);
    if (count === 0) throw Error('Incomplete parser input frame');
    read += count;
  }
  return bytes;
}

// Parser requests are consumed from stdin. A single write-once sequence keeps
// the exact diagnostic frames together and avoids deleting names at last use.
export function createParserInputs(directory, reference) {
  if (reference.path !== join(directory, 'retention.control')) throw Error('Parser input owner differs');
  const parent = directoryIdentity(directory);
  const path = join(directory, frameFileName);
  const fd = openSync(path, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    const meta = {version: 1, path, generation: reference.id, parent, ...identity(fd), frames: []};
    const header = frameHeader(meta.generation);
    writeAt(fd, header, 0);
    fsyncSync(fd);
    return {fd, meta, size: header.length};
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

export function appendParserInput(writer, log, bytes) {
  const name = basename(log) + '.request';
  if (dirname(log) !== dirname(writer.meta.path) || !/^[a-z0-9-]+\.request$/.test(name) ||
      writer.meta.frames.some(row => row.name === name)) throw Error('Duplicate or unrelated parser frame');
  if (fstatSync(writer.fd).size !== writer.size) throw Error('Parser input writer size changed');
  const frame = {name, length: bytes.length, digest: fileDigest(bytes)};
  const label = frameLabel(frame);
  frame.offset = writer.size + label.length;
  writeAt(writer.fd, label, writer.size);
  writeAt(writer.fd, bytes, frame.offset);
  fsyncSync(writer.fd);
  writer.size = frame.offset + bytes.length;
  writer.meta.frames.push(frame);
  return frame;
}

function openParserInputs(meta, reference, write) {
  const directory = dirname(reference.path);
  if (meta.version !== 1 || meta.generation !== reference.id || meta.path !== join(directory, frameFileName) ||
      !sameIdentity(directoryIdentity(directory), meta.parent)) throw Error('Parser input directory or generation changed');
  const fd = openSync(meta.path, constants.O_NOFOLLOW | constants.O_NONBLOCK | (write ? constants.O_RDWR : constants.O_RDONLY));
  try {
    const header = frameHeader(reference.id);
    if (!sameIdentity(identity(fd), meta) || !readAt(fd, header.length, 0).equals(header))
      throw Error('Parser input backing file changed');
    return fd;
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

function validateFrames(fd, meta, inspectBytes, exactSize = true) {
  let cursor = frameHeader(meta.generation).length;
  const size = fstatSync(fd).size;
  const names = new Set();
  for (const frame of meta.frames) {
    if (!/^[a-z0-9-]+\.request$/.test(frame.name) || names.has(frame.name) || !validDigest(frame.digest) ||
        !Number.isSafeInteger(frame.length) || frame.length < 0) throw Error('Invalid parser input inventory');
    names.add(frame.name);
    const label = frameLabel(frame);
    if (frame.offset !== cursor + label.length || !Number.isSafeInteger(frame.offset + frame.length) ||
        frame.offset + frame.length > size || !readAt(fd, label.length, cursor).equals(label))
      throw Error('Parser input inventory differs from its backing file');
    if (inspectBytes && fileDigest(readAt(fd, frame.length, frame.offset)) !== frame.digest)
      throw Error('Parser input frame digest differs');
    cursor = frame.offset + frame.length;
  }
  if (exactSize && cursor !== size) throw Error('Unclassified data in the parser input backing file');
}

export function readParserInput(meta, reference, name) {
  const claim = acquireRunGeneration(reference);
  if (claim.status !== 'acquired') throw Error('Parser input admission is ' + claim.status);
  try {
    const fd = openParserInputs(meta, reference, false);
    try {
      validateFrames(fd, meta, false, false);
      const frame = meta.frames.find(row => row.name === name);
      if (!frame) throw Error('Unknown parser input frame');
      const bytes = readAt(fd, frame.length, frame.offset);
      if (fileDigest(bytes) !== frame.digest) throw Error('Parser input frame digest differs');
      return bytes;
    } finally { closeSync(fd); }
  } finally { closeSync(claim.fd); }
}

export function observeParserInputs(meta, reference, inspectBytes = false) {
  const claim = acquireRunGeneration(reference);
  if (claim.status === 'busy') return {status: 'unknown', reason: 'exclusive close in progress'};
  try {
    const fd = openParserInputs(meta, reference, false);
    try {
      const size = fstatSync(fd).size;
      if (claim.status === 'sealed') {
        if (claim.retired && size === frameHeader(reference.id).length) return {status: 'retired', frames: meta.frames.length,
          ...(claim.native_dispositions ? {native_dispositions: true} : {})};
        return {status: 'held', reason: 'sealed generation awaiting physical retirement'};
      }
      if (inspectBytes) validateFrames(fd, meta, true);
      return {status: inspectBytes ? 'available' : 'open', frames: meta.frames.length};
    } finally { closeSync(fd); }
  } finally { if (claim.status === 'acquired') closeSync(claim.fd); }
}

export function observeRunPublication(path, report, digest) {
  const reference = report.input_generation;
  if (!reference || reference.path !== join(dirname(path), 'retention.control')) return;
  const current = lstatSync(path, {bigint: true});
  if (!current.isFile() || !sameIdentity({device: String(current.dev), inode: String(current.ino)}, reference.result_file ?? {}))
    throw Error('Verification result identity changed');
  // The published digest is written once, before the terminal result. Raw
  // retirement changes separate bytes and can hold its exclusive lock here.
  const fd=openSync(reference.path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    readBoundOutcome(fd,reference,digest);
    const named=lstatSync(reference.path,{bigint:true});
    if(!sameIdentity(identity(fd),{device:String(named.dev),inode:String(named.ino)}))
      throw Error('Published generation control replaced');
  } finally {closeSync(fd);}
  return true;
}

function readTerminalReport(path, expectedDigest) {
  if (!isAbsolute(path) || basename(path) !== 'verification.json' || !validDigest(expectedDigest))
    throw Error('Parser retirement requires the exact verification result and digest');
  const directory = dirname(path);
  const parent = directoryIdentity(directory);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const reportIdentity = identity(fd);
    const bytes = readFileSync(fd);
    if (fileDigest(bytes) !== expectedDigest) throw Error('Parser retirement result digest differs');
    const report = JSON.parse(bytes);
    if (!sameIdentity(reportIdentity, report.input_generation?.result_file ?? {})) throw Error('Verification result identity changed');
    if (JSON.stringify(report.result_record) !== JSON.stringify(verificationOutcomeRecord(report)) ||
        report.input_generation?.path !== join(directory, 'retention.control') ||
        !report.parser_inputs || !sameIdentity(parent, report.parser_inputs.parent))
      throw Error('Parser retirement result or original generation is unverified');
    fsyncSync(fd);
    const directoryFd = openSync(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try { fsyncSync(directoryFd); } finally { closeSync(directoryFd); }
    const current = lstatSync(path, {bigint: true});
    if (!sameIdentity(reportIdentity, {device: String(current.dev), inode: String(current.ino)}) ||
        !sameIdentity(parent, directoryIdentity(directory))) throw Error('Fixed result location has changed');
    return report;
  } finally { closeSync(fd); }
}

// The capture process supplies identity from the descriptors it created,
// after both native pipes closed and before those descriptors are released.
export function capturedStreamIdentity(fd) {
  const original = identity(fd);
  const stamp = fstatSync(fd, {bigint: true});
  return {...original, birth: String(stamp.birthtimeNs), changed: String(stamp.ctimeNs),
    bytes: Number(stamp.size)};
}

function captureLocation(fd, path, member) {
  const bound = capturedStreamIdentity(fd);
  const named = lstatSync(path, {bigint: true});
  if (!sameIdentity(bound, member) || bound.birth !== member.birth || !named.isFile() ||
      String(named.dev) !== member.device || String(named.ino) !== member.inode ||
      String(named.birthtimeNs) !== member.birth) throw Error('Native stream identity changed: ' + path);
  return bound;
}

export function readCapturedStream(path, original) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = captureLocation(fd, path, original);
    if (before.changed !== original.changed || before.bytes !== original.bytes) throw Error('Native capture changed: ' + path);
    const bytes = readFileSync(fd);
    const after = captureLocation(fd, path, original);
    if (after.changed !== before.changed || bytes.length !== before.bytes) throw Error('Native capture changed while reading: ' + path);
    return {bytes, member: {path, ...original, digest: fileDigest(bytes)}};
  } finally { closeSync(fd); }
}

function ownedStreamMembers(report, reportPath) {
  const result = new Map();
  const listed = new Map(report.raw_artifacts.map(row => [row.path,row]));
  function collect(log,members) {
    if (!members) return;
    if (dirname(log) !== dirname(reportPath)) throw Error('Unbound native stream producer');
    for (const role of ['stdout','stderr']) {
      const member = members[role], path = log + '.' + role, raw = listed.get(path);
      if (member?.path !== path || result.has(path) || !validDigest(member.digest) ||
          raw?.bytes !== member.bytes || raw.digest !== member.digest) throw Error('Unverified native stream membership: ' + path);
      result.set(path,member);
    }
  }
  for (const step of report.steps) {
    if (!step.captured_streams) continue;
    if (step.context?.run !== reportPath) throw Error('Unbound native stream result');
    collect(step.log,step.captured_streams);
  }
  for (const frame of report.parser_inputs?.frames ?? []) {
    if (!/^[a-z0-9-]+\.request$/.test(frame.name)) throw Error('Invalid parser stream source');
    collect(join(dirname(reportPath),frame.name.slice(0,-'.request'.length)),frame.captured_streams);
  }
  return [...result.values()];
}

// Each private generation has its own small append-only declaration history.
// Persist the new prefix and its length/hash in the inactive tip before
// publishing one selector byte. Process death exposes either committed prefix;
// an uncommitted suffix grants no source and is overwritten on retry.
const tipSize = 40;
const validOwnerText = value => typeof value === 'string' && value.trim() === value &&
  value.length > 0 && !/[\u0000-\u001f\u007f]/u.test(value);
const fallbackOwner = 'failed-command-diagnosis';
const fallbackCondition = 'all references to this failed command source have been resolved or transferred';
function failedCommandSources(report) {
  return new Set(report.steps.filter(step => Number.isInteger(step.status) && step.status !== 0)
    .flatMap(step => Object.values(step.captured_streams ?? {}).filter(member => member.bytes > 0).map(member => member.path)));
}
function externalSourceDecision(member) {
  return {status:'retained',source_reference:member.path,source_digest:member.digest,owner:fallbackOwner,release_condition:fallbackCondition};
}

function sourceDispositions(fd, reference, digest, members) {
  const tipStart = readBoundOutcome(fd, reference, digest) + 1;
  const dataStart = tipStart + 2 * tipSize;
  const {format} = phaseAt(fd, reference);
  let bytes = Buffer.alloc(0);
  if (format === 1 || format === 2) {
    const tip = readAt(fd, tipSize, tipStart + (format - 1) * tipSize);
    const length = Number(tip.readBigUInt64BE());
    if (!Number.isSafeInteger(length) || length < 1 || length > fstatSync(fd).size - dataStart)
      throw Error('Incomplete native source dispositions');
    bytes = readAt(fd, length, dataStart);
    if (fileDigest(bytes) !== tip.subarray(8).toString('hex') || bytes.at(-1) !== 10)
      throw Error('Native source disposition digest differs');
  }
  const rows = new Map();
  const byPath = new Map(members.map(member => [member.path, member]));
  function apply(record) {
    const {status, source_reference, source_digest, owner, release_condition, close_stamp} = record;
    if (!byPath.has(source_reference) || byPath.get(source_reference).digest !== source_digest ||
        !validOwnerText(owner) || !validOwnerText(release_condition) ||
        !['retained','released'].includes(status) ||
        close_stamp !== undefined && (status !== 'released' || !/^[0-9]+$/.test(close_stamp)))
      throw Error('Unbound native source disposition');
    if (!rows.has(source_reference)) rows.set(source_reference, new Map());
    const owners = rows.get(source_reference);
    const prior = owners.get(owner);
    if (status === 'retained' ? prior : prior?.status !== 'retained' || prior.release_condition !== release_condition)
      throw Error('Inconsistent native source disposition');
    owners.set(owner, record);
  }
  for (const line of bytes.toString('utf8').split('\n').slice(0,-1)) apply(JSON.parse(line));
  function append(records) {
    if (!records.length) return;
    for (const record of records) apply(record);
    const previous = phaseAt(fd, reference);
    if (previous.format === 0) writePhase(fd, reference, 3, previous.state);
    const next = previous.format === 1 ? 2 : 1;
    const delta = Buffer.from(records.map(record => JSON.stringify(record) + '\n').join(''));
    writeAt(fd, delta, dataStart + bytes.length);
    bytes = Buffer.concat([bytes, delta]);
    const tip = Buffer.alloc(tipSize);
    tip.writeBigUInt64BE(BigInt(bytes.length));
    createHash('sha256').update(bytes).digest().copy(tip, 8);
    writeAt(fd, tip, tipStart + (next - 1) * tipSize);
    fsyncSync(fd);
    writePhase(fd, reference, next, previous.state);
  }
  return {forMember: path => [...(rows.get(path)?.values() ?? [])], append};
}

function exactSource(fd, member) {
  const before = captureLocation(fd, member.path, member);
  if (before.bytes !== member.bytes) throw Error('Native source extent differs: ' + member.path);
  const hash = createHash('sha256');
  const chunk = Buffer.alloc(64 * 1024);
  for (let position = 0; position < before.bytes;) {
    const count = readSync(fd, chunk, 0, Math.min(chunk.length, before.bytes - position), position);
    if (!count) throw Error('Incomplete native source: ' + member.path);
    hash.update(chunk.subarray(0,count));
    position += count;
  }
  if (hash.digest('hex') !== member.digest || captureLocation(fd, member.path, member).changed !== before.changed)
    throw Error('Native source digest or identity differs: ' + member.path);
  return before;
}

function finishSourceRelease(fd, member, stamp) {
  const current = captureLocation(fd, member.path, member);
  if (current.bytes === 0) {fsyncSync(fd); return;}
  if (current.changed !== stamp) throw Error('Retired native stream has new bytes: ' + member.path);
  exactSource(fd, member);
  ftruncateSync(fd,0);
  fsyncSync(fd);
  if (captureLocation(fd, member.path, member).bytes !== 0) throw Error('Native source release incomplete');
}

export function changeNativeSource(action, path, digest, source_reference, source_digest, owner, release_condition) {
  if (!['retain-native-source','release-native-source'].includes(action) || !validOwnerText(owner) ||
      !validOwnerText(release_condition) || !validDigest(source_digest)) throw Error('Invalid native source disposition');
  const report = readTerminalReport(path,digest);
  const members = ownedStreamMembers(report,path);
  const member = members.find(item => item.path === source_reference && item.digest === source_digest);
  if (!member || report.status !== 'failed') throw Error('Expected a captured native source of the exact failed result');
  const failedCommand = failedCommandSources(report).has(member.path);
  if (owner === fallbackOwner && (!failedCommand || release_condition !== fallbackCondition))
    throw Error('The failed command owner requires its original external-reference release condition');
  const retaining = action === 'retain-native-source';
  const result = openRunGeneration(report.input_generation,true,(state,_seal,_finish,control) => {
    const claims = sourceDispositions(control, report.input_generation, digest, members);
    const entries = claims.forMember(member.path);
    let prior = entries.find(row => row.owner === owner);
    const live = entries.some(row => row.status === 'retained');
    const needsDecision = failedCommand && (state !== 'R' || live) && !entries.some(row => row.owner === fallbackOwner);
    if (prior && prior.release_condition !== release_condition) throw Error('Native source release condition differs');
    if (retaining && (prior?.status === 'released' || !prior && state !== 'O' && !(state === 'S' && failedCommand) && !live))
      throw Error('Cannot retain a native source after disposal or producer retirement');
    if (!retaining && !prior && !(owner === fallbackOwner && needsDecision)) throw Error('No matching receiving owner for this native source');
    const fd = openSync(member.path, (retaining ? constants.O_RDONLY : constants.O_RDWR) | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const record = {status: retaining ? 'retained' : 'released', source_reference, source_digest, owner, release_condition};
      const checked = needsDecision ? exactSource(fd,member) : null;
      if (needsDecision) {
        const decision = externalSourceDecision(member);
        claims.append([decision]);
        entries.push(decision);
        if (owner === fallbackOwner) prior = decision;
      }
      if (retaining) {
        if (!checked) exactSource(fd,member);
        if (!prior) claims.append([record]);
      } else if (prior.status === 'retained') {
        const physical = checked ?? exactSource(fd,member);
        const last = !entries.some(row => row.owner !== owner && row.status === 'retained');
        if (last && state !== 'O') record.close_stamp = physical.changed;
        claims.append([record]);
        if (record.close_stamp) finishSourceRelease(fd,member,record.close_stamp);
      } else if (prior.close_stamp) {
        finishSourceRelease(fd,member,prior.close_stamp);
      }
      return record;
    } finally {closeSync(fd);}
  });
  return result.status === 'busy' ? {status:'held',reason:'active reader or disposition',next:'retry this exact native source disposition'} : result;
}

export function withNativeSourceObservation(report, path, digest, observe) {
  return openRunGeneration(report.input_generation,false,null,(state,fd) => {
    const members = ownedStreamMembers(report,path);
    const claims = sourceDispositions(fd,report.input_generation,digest,members);
    return observe(state,claims);
  });
}

export function observeClosedStream(member, entries) {
  const fd = openSync(member.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const retained = entries.filter(row => row.status === 'retained');
    if (retained.length) {
      exactSource(fd,member);
      return {status:'retained',owners:retained};
    }
    return {status:captureLocation(fd,member.path,member).bytes === 0 ? 'retired' : 'drifted'};
  } finally {closeSync(fd);}
}

function checkedCapturedStream(fd, member, state) {
  const current = captureLocation(fd,member.path,member);
  if (state !== 'O' && current.bytes === 0) return current;
  if (current.bytes !== member.bytes) throw Error('Unresolved native stream changes: ' + member.path);
  if (current.changed !== member.changed) exactSource(fd,member);
  return current;
}

function withCapturedStreams(report, reportPath, digest, state, control, use) {
  const opened = [];
  try {
    const members = ownedStreamMembers(report,reportPath);
    const claims = sourceDispositions(control,report.input_generation,digest,members);
    // A pre-existing Finding can name a failed command stream directly.
    // Plain diagnosis closure alone cannot end that source's external use.
    const failed = report.status === 'failed' ? failedCommandSources(report) : new Set();
    const fallback = [];
    for (const member of members) {
      const fd = openSync(member.path, constants.O_RDWR | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      opened.push({member,fd});
      const entries = claims.forMember(member.path);
      const hasLive = entries.some(row => row.status === 'retained');
      if (hasLive) {
        const current = captureLocation(fd,member.path,member);
        if (current.bytes !== member.bytes || current.changed !== member.changed) exactSource(fd,member);
      } else {
        const current = checkedCapturedStream(fd,member,state);
        if (state === 'R' && current.bytes && !entries.some(row => row.close_stamp === current.changed))
          throw Error('Retired native stream has new bytes: ' + member.path);
      }
      if (failed.has(member.path) && (state !== 'R' || hasLive) && !entries.some(row => row.owner === fallbackOwner) &&
          captureLocation(fd,member.path,member).bytes > 0) {
        exactSource(fd,member);
        fallback.push(externalSourceDecision(member));
      }
    }
    claims.append(fallback);
    return use(() => {
      let released = 0, allocatedBefore = 0, allocatedAfter = 0;
      const retained = [];
      for (const {member,fd} of opened) {
        const entries = claims.forMember(member.path);
        const live = entries.filter(row => row.status === 'retained');
        if (live.length) {
          retained.push(...live);
          continue;
        }
        const physical = checkedCapturedStream(fd,member,state);
        const before = fstatSync(fd);
        if (physical.bytes > 0) {
          if (state === 'R') finishSourceRelease(fd,member,entries.find(row => row.close_stamp === physical.changed)?.close_stamp);
          else {ftruncateSync(fd,0); fsyncSync(fd);}
          if (captureLocation(fd,member.path,member).bytes !== 0) throw Error('Native stream extent changed at retirement');
        }
        released += physical.bytes;
        allocatedBefore += before.blocks * 512;
        allocatedAfter += fstatSync(fd).blocks * 512;
      }
      return {members: opened.length, released, allocatedBefore, allocatedAfter, retained,
        ...(retained.length ? {next_release:{operation:'release-native-source',result:reportPath,result_digest:digest,
          when:'The receiving owner has satisfied its recorded release condition.'}} : {})};
    });
  } finally {for (const {fd} of opened) closeSync(fd);}
}

// Only a newly enrolled embedded analysis has an expiring facts batch. Its
// parent has already reread every original, then published this exact result.
// Standalone, historical and incomplete acquisitions keep their original data.
export function beginArchitectureFacts(target,owner) {
  const stage=join(dirname(target),'fact-release');mkdirSync(stage,{mode:0o700});
  const fd=openSync(join(stage,'state'),constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try{
    writeAt(fd,Buffer.from('O'+owner.id),0);fsyncSync(fd);
    return {version:1,target,directory:directoryIdentity(target),stage:directoryIdentity(stage),control:identity(fd),members:[]};
  }finally{closeSync(fd);}
}

export function retireArchitectureFacts(path,digest) {
  try{return retireBoundArchitectureFacts(path,digest);}
  catch(error){return {status:'held',reason:String(error),next:'ordinary reopen after original producer resolution'};}
}

function retireBoundArchitectureFacts(path,digest) {
  const report=readTerminalReport(path,digest);
  if(!report.architecture_verdict)return;
  observeRunPublication(path,report,digest);
  const result=openRunGeneration(report.input_generation,true,(state)=>state==='R'?releaseArchitectureVerdict(report):
    {status:'held',reason:'active verification or diagnosis',next:'ordinary reopen after readers and diagnosis close'});
  return result.status==='busy'?{status:'held',reason:'active reader',next:'ordinary reopen after final read'}:result;
}

function releaseArchitectureVerdict(report) {
  const selected=report.architecture_verdict;
  const index=selected.analysis,gate=selected.gate;
  const producer=dirname(gate);
  if(!report.producer_reports.includes(gate)||dirname(producer)!==report.output.runRoot||
      basename(gate)!=='gate.json'||index!==join(producer,'analysis.json'))
    throw Error('Unbound managed architecture selection');
  const dependency=report.dependencies.find(row=>row.path===index);
  if(!dependency)return {status:'held',reason:'no checked analysis index',next:'recover the original producer',holds:[]};
  const bytes=readFileSync(index);
  if(fileDigest(bytes)!==dependency.digest)throw Error('Managed architecture index changed');
  const analysis=JSON.parse(bytes),batch=analysis.verdict_facts;
  if(analysis.path!==index||analysis.kind!=='architecture-analysis'||analysis.verdict_owner?.id!==report.input_generation.id||
      !sameIdentity(analysis.verdict_owner??{},report.input_generation)||analysis.verdict_owner.path!==report.input_generation.path||
      analysis.status!=='completed'||analysis.pass!==true||!analysis.originals_complete||
      batch?.version!==1||batch.target!==join(producer,'facts')||!analysis.invocations||
      analysis.invocations!==batch.members.length)
    return {status:'held',reason:'incomplete original analysis registration',next:'recover the original producer',holds:[]};
  const bound=new Map(report.dependencies.map(row=>[row.path,row]));
  const chamber=join(producer,'fact-release'),holds=[];
  if(!sameIdentity(directoryIdentity(chamber),batch.stage))throw Error('Changed architecture release directory');
  const marker=openSync(join(chamber,'state'),constants.O_RDWR|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    if(!sameIdentity(identity(marker),batch.control))throw Error('Changed architecture release marker');
    const state=readFileSync(marker,'utf8');
    if(state==='F'+report.input_generation.id)return {status:'retired',rechecked:false};
    if(state!=='O'+report.input_generation.id)throw Error('Unresolved architecture release marker');
    let removed=0,allocated=0,absent=0;
    for(const member of batch.members) {
      if(dirname(member.path)!==batch.target||!(/^[1-9][0-9]*\.facts$/).test(basename(member.path))||
          bound.get(member.path)?.bytes!==member.bytes)throw Error('Unbound managed compiler fact');
      try {
        const effect=retireAnnouncedMember(batch,member,chamber);
        if(effect.state==='absent')absent++;
        else{removed++;allocated+=effect.referenced_allocation;}
      }catch(error){holds.push({path:member.path,reason:String(error),next:'owner resolution then ordinary reopen'});}
    }
    for(const dir of [batch.target,chamber]){
      const fd=openSync(dir,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
      try{fsyncSync(fd);}finally{closeSync(fd);}
    }
    if(!holds.length){writeAt(marker,Buffer.from('F'),0);fsyncSync(marker);}
    return {status:holds.length?'partially_held':'retired',registered:batch.members.length,removed,previously_absent:absent,
      referenced_allocated_bytes:allocated,holds};
  }finally{closeSync(marker);}
}

// The private frame backing is never unlinked or recursively removed. After
// admission closes, shrink only the same checked descriptor to its durable
// generation header. The terminal report preserves every original frame digest.
export function retirePublishedParserInputs(path, expectedDigest, {closedDiagnosis = null} = {}) {
  const report = readTerminalReport(path, expectedDigest);
  if (closedDiagnosis !== null && (report.status !== 'failed' || closedDiagnosis !== expectedDigest)) throw Error('Diagnosis closure requires its exact failed result');
  if (!report.parser_inputs.frames.every(frame => frame.native_complete === true) ||
      report.steps.some(step => step.capture_complete === false || !Number.isInteger(step.status) || step.error))
    return {status: 'held', reason: 'native outcome unresolved', next: 'recover the original execution'};
  const acknowledged = diagnosisState(report.input_generation, expectedDigest, closedDiagnosis === expectedDigest);
  if (report.status !== 'completed' && (report.status !== 'failed' || !acknowledged))
    return {status: 'held', reason: 'diagnosis or unresolved execution', next: 'close diagnosis for the exact failed result'};
  const meta = report.parser_inputs, reference = report.input_generation;
  const outcome = openRunGeneration(reference, true, (state, seal, finish, control) => withCapturedStreams(report, path, expectedDigest, state, control, releaseStreams => {
    const fd = openParserInputs(meta, reference, true);
    try {
      const header = frameHeader(reference.id);
      const before = fstatSync(fd);
      if (state !== 'O' && before.size === header.length) {
        fsyncSync(fd);
        const native_streams = releaseStreams();
        if (state === 'S') finish();
        return {status: 'retired', released: 0, native_streams};
      }
      if (state === 'R') throw Error('Retired parser input file has new bytes');
      validateFrames(fd, meta, true);
      seal();
      const current = lstatSync(meta.path, {bigint: true});
      if (!current.isFile() || !sameIdentity(identity(fd), meta) ||
          !sameIdentity({device: String(current.dev), inode: String(current.ino)}, meta) ||
          !sameIdentity(directoryIdentity(dirname(path)), meta.parent)) throw Error('Parser input identity changed at retirement');
      ftruncateSync(fd, header.length);
      fsyncSync(fd);
      const named = lstatSync(meta.path, {bigint: true});
      if (!sameIdentity({device: String(named.dev), inode: String(named.ino)}, meta) ||
          !sameIdentity(directoryIdentity(dirname(path)), meta.parent))
        throw Error('The original parser input extent was released but its named location changed; inspect the original generation');
      const native_streams = releaseStreams();
      finish();
      return {status: 'retired', native_streams, released: before.size - header.length,
        allocatedBefore: before.blocks * 512, allocatedAfter: fstatSync(fd).blocks * 512};
    } finally { closeSync(fd); }
  }));
  return outcome.status === 'busy'
    ? {status: 'held', reason: 'active reader', next: 'last release or ordinary reopen'} : outcome;
}

// Each managed Cargo generation owns a newly allocated private leaf. A later
// run can take the warm leaf only through an actual terminal predecessor whose
// readers and diagnosis have closed. Older schema-1 targets stay at their
// published locations. Cargo maintains the selected target as build data.
const slotMark = 'build-generation.control';
const slotPrefix = 'keelume-managed-build/1\n';
const uuidPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

function slotHeader(id, owner) {
  if (!uuidPattern.test(id) || !uuidPattern.test(owner)) throw Error('Invalid managed build generation');
  return Buffer.from(slotPrefix + id + '\n' + owner + '\n','ascii');
}

function verifySlotPath(reference, compilerRoot) {
  const path = reference.target;
  if (dirname(path) !== compilerRoot || !(/^managed-build-[A-Za-z0-9]{6}$/.test(basename(path)) ||
      basename(path) === 'managed-build-' + reference.id && uuidPattern.test(reference.id)) ||
      !sameIdentity(directoryIdentity(path),reference.directory)) throw Error('Managed build target identity changed');
  return join(path,slotMark);
}

function acquiredSlotControl(reference, compilerRoot, exclusiveAccess, operation, retired = false) {
  const path = verifySlotPath(reference,compilerRoot);
  let fd;
  try {fd=openSync(path,flags(exclusiveAccess ? exclusive : shared) |
      (exclusiveAccess ? constants.O_RDWR : constants.O_RDONLY));}
  catch (error) {
    if (error.code==='EAGAIN'||error.code==='EWOULDBLOCK') return {status:'busy'};
    throw error;
  }
  try {
    const expected=slotHeader(reference.id,reference.owner.id);
    if (retired) expected[0]=70;
    if (!sameIdentity(identity(fd),reference.control) || fstatSync(fd).size!==expected.length) throw Error('Managed build marker identity changed');
    if (!readAt(fd,expected.length,0).equals(expected)) return {status:'superseded'};
    return operation(fd);
  } finally {closeSync(fd);}
}

export function withBuildGeneration(reference, compilerRoot, use) {
  const reader=acquireRunGeneration(reference.owner);
  if (reader.status!=='acquired') throw Error('Managed build reader admission is '+reader.status);
  try {
    const checked=acquiredSlotControl(reference,compilerRoot,false,()=>({status:'active'}));
    if (checked.status!=='active') throw Error('Managed build generation is '+checked.status);
    return use(reader.fd);
  } finally {closeSync(reader.fd);}
}

// Publish the incoming run's recovery locator before a warm marker can change.
// A read of this file, including one after interruption, never grants a build.
const transferName = 'build-transfer.json';

function writeBuildIntent(owner, transition) {
  const parent = dirname(owner.path), directory = directoryIdentity(parent);
  const record = {version: 1, directory, owner, ...transition};
  const fd = openSync(join(parent, transferName), constants.O_WRONLY | constants.O_CREAT |
    constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    writeAt(fd, Buffer.from(JSON.stringify(record) + '\n'), 0);
    fsyncSync(fd);
  } finally {closeSync(fd);}
  const parentFd = openSync(parent, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {fsyncSync(parentFd);} finally {closeSync(parentFd);}
}

// Read from the discovered run's own directory. Even a valid intent cannot
// tell us that a build completed or that any files are eligible for removal.
export function observeInterruptedBuildTransfer(reportPath, progress) {
  const parent = dirname(reportPath), path = join(parent, transferName);
  const hold = {status: 'held', path, reason: 'unresolved build transfer', next: 'recover the original build and its recorded location'};
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    return error.code === 'ENOENT' ? undefined : {...hold, reason: String(error)};
  }
  try {
    identity(fd);
    if (fstatSync(fd).size > 65536) throw Error('Invalid build transfer size');
    const record = JSON.parse(readFileSync(fd)), {old, owner, previous} = record;
    if (record.version !== 1 || !sameIdentity(directoryIdentity(parent), record.directory) ||
        owner.path !== join(parent, 'retention.control') || !uuidPattern.test(owner.id)) throw Error('Build intent owner differs');
    if (record.kind === 'allocate') {
      if (!uuidPattern.test(record.id) || !isAbsolute(record.target) ||
          basename(record.target) !== 'managed-build-' + record.id) throw Error('Build allocation location differs');
      const observed = {...hold, target:record.target, intended_owner:owner.id,
        reason:'unresolved fresh build allocation', next:'recover the original allocator; keep unrelated contents intact'};
      const digest = progress?.compiler?.compiler?.digest;
      if (!validDigest(digest) || progress.input_generation?.id !== owner.id || !sameIdentity(progress.input_generation, owner) ||
          dirname(record.target) !== join(progress.output.buildRoot, 'installed-product-' + digest)) return observed;
      try {
        // Existence is diagnostic only. An object at the reserved name could
        // predate the attempted mkdir or have replaced its result.
        lstatSync(record.target);
        observed.location = 'exists_unconfirmed';
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        observed.location = 'missing';
      }
      return observed;
    }
    if ((record.kind !== undefined && record.kind !== 'takeover') ||
        previous.path !== join(dirname(old.owner.path), 'verification.json') ||
        dirname(dirname(previous.path)) !== dirname(parent) || !validDigest(previous.digest) ||
        !uuidPattern.test(owner.id) || !uuidPattern.test(old.id)) throw Error('Build transfer binding differs');
    const observed = {...hold, target: old.target, predecessor_result: previous.digest, intended_owner: owner.id};
    const compiler = progress?.compiler?.compiler?.digest;
    // Incomplete progress can lose its compiler binding. Keep the exact
    // diagnostic locator, without opening a target selected by the record.
    if (!validDigest(compiler) || progress.input_generation?.id !== owner.id ||
        !sameIdentity(progress.input_generation, owner)) return observed;
    const root = join(progress.output.buildRoot, 'installed-product-' + compiler);
    let marker = acquiredSlotControl(old, root, false, () => ({status:'predecessor'}), old.retirement_version===1);
    if (marker.status === 'superseded') {
      marker = acquiredSlotControl({...old, owner}, root, false, () => ({status:'intended_owner'}));
    }
    return {...observed, marker: marker.status};
  } catch (error) {
    return {...hold, reason:String(error)};
  } finally {closeSync(fd);}
}

// Checked history supplies completed predecessors. A fresh allocation is
// independent of stale, busy, externally retained, or unresolved old data.
export function selectBuildGeneration(compilerRoot, owner, previousReports) {
  const retained=[];
  for (const previous of previousReports) {
    const report=previous.report, old=report?.build_generation;
    if (!previous.verified || !old || dirname(old.target)!==compilerRoot ||
        (previous.parser_input_retirement?.status!=='retired' && !previous.standalone_retired) ||
        old.owner?.path!==join(dirname(previous.path),'retention.control') ||
        old.owner.id!==report.input_generation?.id) continue;
    let transitionStarted=false;
    try {
      const priorReader=acquireRunGeneration(old.owner);
      if (priorReader.status==='acquired') {closeSync(priorReader.fd);continue;}
      if (!priorReader.retired) continue;
      // A private target with native member receipts becomes reusable after
      // completed retirement. A partial effect keeps its generation isolated.
      const retired=old.retirement_version===1;
      if(retired&&previous.cargo_output_retirement?.status!=='registered_members_closed')continue;
      const next=acquiredSlotControl(old,compilerRoot,true,fd=>{
        const nextHeader=slotHeader(old.id,owner.id);
        if(retired){
          // A proven name was vacant at last release. Respect an independent
          // writer that occupied it before this next actual Cargo invocation.
          for(const m of registeredCargoOutputs(report,old).claims.values()){
            if(old.export&&m.path.startsWith(old.export.target+'/'))continue; // The next export has a distinct root.
            checkCargoParent(m);
            if(lookup(m.path))throw Error('A new file occupies a retired Cargo output: '+m.path);
          }
        }
        transitionStarted=true;
        writeBuildIntent(owner,{kind:'takeover',old,previous:{path:previous.path,digest:previous.digest}});
        const reference={...old,owner,...(retired?{stage:stageFor(owner)}:{})};
        writeAt(fd,nextHeader,0);
        fsyncSync(fd);
        return {status:'acquired',reference,previous_result:previous.digest,retained};
      },retired);
      if (next.status==='acquired') return next;
    } catch(error) {
      if(transitionStarted)throw error;
      retained.push({target:old.target,reason:String(error),next:'inspect the original build generation'});
    }

  }
  const id=randomUUID(), target=join(compilerRoot,'managed-build-'+id);
  writeBuildIntent(owner,{kind:'allocate',target,id});
  // Exclusive mkdir never adopts an existing object at the intended path.
  mkdirSync(target,{mode:0o700});
  const directory=directoryIdentity(target);
  const fd=openSync(join(target,slotMark),constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try {
    const control=identity(fd);
    writeAt(fd,slotHeader(id,owner.id),0);
    fsyncSync(fd);
    const parent=openSync(target,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
    try {fsyncSync(parent);} finally {closeSync(parent);}
    const compilerDir=openSync(compilerRoot,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
    try {fsyncSync(compilerDir);} finally {closeSync(compilerDir);}
    return {status:'acquired',reference:{target,directory,id,control,owner,retirement_version:1,stage:stageFor(owner)},previous_result:null,retained};
  } finally {closeSync(fd);}
}

// Cargo-nextest forwards native Cargo JSON records before its own binary list.
// Keep the original bytes from the final line for both nextest consumers. The
// returned name sets describe native emissions; they do not confer file custody.
export function nextestBuildMessages(bytes) {
  if (!Buffer.isBuffer(bytes)) throw Error('Nextest build output must be original bytes');
  let at = 0, summary = null, finished = false, artifacts = 0;
  while (at < bytes.length) {
    const newline = bytes.indexOf(10, at);
    const end = newline === -1 ? bytes.length : newline + 1;
    const line = bytes.subarray(at, end);
    const row = JSON.parse(line);
    if (summary || !row || typeof row !== 'object') throw Error('Unexpected trailing nextest build message');
    if (row.reason === 'compiler-artifact') {
      if (finished || typeof row.fresh !== 'boolean' || !Array.isArray(row.filenames) ||
          row.filenames.some(path => typeof path !== 'string') || typeof row.package_id !== 'string')
        throw Error('Invalid Cargo artifact emission');
      artifacts++;
    } else if (row.reason === 'build-finished') {
      if (finished || row.success !== true) throw Error('Cargo did not finish the nextest build');
      finished = true;
    } else if (!Object.hasOwn(row, 'reason')) {
      if (!finished || !row['rust-build-meta'] || !row['rust-binaries'])
        throw Error('Unbound nextest binary metadata');
      summary = {offset: at, bytes: line.length, digest: fileDigest(line)};
    } else if (finished || !['build-script-executed', 'compiler-message'].includes(row.reason)) {
      throw Error('Unexpected Cargo build message');
    }
    at = end;
  }
  if (!summary) throw Error('Missing final nextest binary metadata');
  return {summary, artifacts, input: bytes.subarray(summary.offset, summary.offset + summary.bytes)};
}
// Capture the native producer's fresh output announcements while stdout is
// arriving. The receiver records regular physical files in this newly allocated
// generation only. A filename discovered in a tree walk cannot join the batch.
export function cargoOutputReceiver(request, target = process.env.CARGO_TARGET_DIR) {
  const generation=request.cargo_output_generation;
  if (!generation) return null;
  if ((target!==generation.target && target!==join(generation.target,'reference-parser') && target!==generation.export?.target) ||
      realpathSync(target)!==target) throw Error('Cargo capture must use the selected producer target');
  if (generation.retirement_version!==1 || !sameIdentity(directoryIdentity(generation.target),generation.directory)||
      (target===generation.export?.target&&!sameIdentity(directoryIdentity(target),generation.export.directory)))
    throw Error('Cargo capture must bind its original private allocation');
  // Date.now() has millisecond precision. Exclude its partially elapsed
  // first millisecond so an already present foreign file cannot be enrolled.
  const observations=[],seen=new Set(),start=BigInt(Date.now()+1)*1_000_000n;
  const nativeTest=request.program==='cargo'&&request.args?.includes('test')&&request.args.includes('--');
  let tail=Buffer.alloc(0),completed=false,ambiguous=false;
  function record(line) {
    if(completed&&nativeTest)return; // Subsequent stdout belongs to the executed libtest.
    let row;
    try {row=JSON.parse(line);} catch {ambiguous=true;return;}
    if(row.reason==='build-finished'){
      if(completed||row.success!==true)ambiguous=true;
      completed=true;return;
    }
    if(row.reason!=='compiler-artifact')return;
    if(completed||typeof row.fresh!=='boolean'||!Array.isArray(row.filenames)||
        typeof row.package_id!=='string'||!row.package_id||!isAbsolute(row.manifest_path??'')||
        !isAbsolute(row.target?.src_path??'')||!Array.isArray(row.target?.kind)){ambiguous=true;return;}
    if(row.fresh)return;
    const image=nativeImage(row,request.cwd,target);
    const aliases=image?compilerAliases(row,request.cwd,image,start):[];
    const debug=image?directRustInputs(row,request,image,start):[];
    for(const path of [...row.filenames,...aliases.map(a=>a.path),...debug.map(m=>m.path)]) {
      if(typeof path!=='string'||!path.startsWith(target+'/')||seen.has(path))continue;
      seen.add(path);
      let fd;
      try {
        if(realpathSync(path)!==path)continue;
        fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
        const st=fstatSync(fd,{bigint:true}), named=lstatSync(path,{bigint:true}), parent=lstatSync(dirname(path),{bigint:true});
        if(!st.isFile()||st.nlink!==1n||st.uid!==BigInt(process.getuid())||st.size===0n||
            st.birthtimeNs<start||st.dev!==named.dev||st.ino!==named.ino)continue;
        const alias=aliases.find(a=>a.path===path);
        const direct=debug.find(m=>m.path===path);
        if((alias&&alias.stamp!==cargoStamp(st))||(direct&&direct.stamp!==cargoStamp(st)))continue;
        observations.push({path,device:String(st.dev),inode:String(st.ino),birth:String(st.birthtimeNs),
          changed:String(st.ctimeNs),modified:String(st.mtimeNs),bytes:Number(st.size),parent_device:String(parent.dev),
          parent_inode:String(parent.ino),package_id:row.package_id,allocated_at_capture:Number(st.blocks)*512,
          ...(path===image?.path?{native_image_role:image.role}:{}),
          ...(alias?{compiler_alias:{image:image.path,image_stamp:alias.imageStamp,role:image.role,source:row.target.src_path,
            selected_digest:alias.digest,declaration_digest:alias.declarationDigest}}:{}),
          ...(direct?{rust_codegen_input:{image:image.path,image_stamp:direct.imageStamp,role:image.role,source:row.target.src_path,unit:direct.unit,producer:direct.producer}}:{})});
      } catch { /* An unconfirmed physical occurrence stays outside this batch. */ }
      finally {if(fd!==undefined)closeSync(fd);}
    }
  }
  return {
    push(chunk){
      tail=tail.length?Buffer.concat([tail,chunk]):chunk;
      let i;
      while((i=tail.indexOf(10))!==-1){record(tail.subarray(0,i));tail=tail.subarray(i+1);}
    },
    finish(success,nativeComplete=success){
      if(tail.length)record(tail);
      return {version:1,generation:generation.id,owner:generation.owner.id,
        complete:(success||nativeTest&&nativeComplete)&&completed&&!ambiguous,members:observations};
    }
  };
}

// rustc dep-info names the compiler export as a left-hand output. A fresh
// native declaration plus byte identity with Cargo's selected export attributes
// that one original. Unknown names, multiple matches and old files stay put.
function cargoStamp(stat) {
  return [stat.dev,stat.ino,stat.birthtimeNs,stat.ctimeNs,stat.mtimeNs,stat.size,stat.nlink].join('/');
}

// Cargo's native row names the primary image. Only the concrete target forms
// whose compiler/linker declarations are understood here can add siblings.
function nativeImage(row,cwd,target) {
  const kind=row.target.kind.join(','),name=row.target.name;
  if(typeof name!=='string'||!/^[A-Za-z0-9_-]+$/.test(name))return null;
  const crate=name.replaceAll('-','_'),host='aarch64-apple-darwin';
  if(row.profile?.test===true&&['lib','bin','test'].includes(kind)&&typeof row.executable==='string'&&row.filenames.includes(row.executable)){
    const path=row.executable,base=basename(path);
    if(dirname(path)===join(target,host,'debug/deps')&&base.startsWith(crate+'-')&&/^[a-f0-9]{16}$/.test(base.slice(crate.length+1)))
      return {path,base,crate,role:'test'};
  }
  if(row.profile?.test!==false)return null;
  if(kind==='bin'&&typeof row.executable==='string'&&row.filenames.includes(row.executable)){
    const manifest=name==='keelume'?'crates/keelume-cli':name==='keelume-reference-evidence'?'tools/reference-evidence/rust':null;
    if(manifest&&row.manifest_path===join(cwd,manifest,'Cargo.toml')&&row.target.src_path===join(cwd,manifest,'src/main.rs')&&
        row.executable===join(target,host,'release',name))return {path:row.executable,crate,role:'binary'};
  }
  if(row.executable!==null||row.filenames.length!==1||typeof row.filenames[0]!=='string')return null;
  const path=row.filenames[0],dir=dirname(path),file=basename(path);
  if(kind==='proc-macro'&&dir===join(target,'debug/deps')&&file.startsWith('lib'+crate+'-')&&
      /^[a-f0-9]{16}\.dylib$/.test(file.slice(crate.length+4)))return {path,base:file.slice(3,-6),crate,role:'proc-macro'};
  if(kind==='custom-build'&&file===name&&/^[a-f0-9]{16}$/.test(basename(dir).slice(-16))&&basename(dir).at(-17)==='-'&&
      ['debug/build','release/build'].some(part=>dirname(dir)===join(target,part)))
    return {path,base:crate+'-'+basename(dir).slice(-16),crate,role:'custom-build'};
  return null;
}

function freshCargoFile(st,start) {
  return st.isFile()&&st.nlink===1n&&st.uid===BigInt(process.getuid())&&st.size>0n&&st.birthtimeNs>=start;
}

function readFreshCargoFile(path,start,maxBytes=Infinity) {
  if(realpathSync(path)!==path)return null;
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd,{bigint:true}),stamp=cargoStamp(st);
    if(!freshCargoFile(st,start)||Number(st.size)>maxBytes)return null;
    const bytes=readFileSync(fd);
    return cargoStamp(fstatSync(fd,{bigint:true}))===stamp&&cargoStamp(lstatSync(path,{bigint:true}))===stamp?{bytes,stamp}:null;
  }finally{closeSync(fd);}
}

function compilerAliases(row,cwd,image,start) {
  if(image.role!=='binary'&&image.role!=='custom-build')return [];
  const script=image.role==='custom-build',dir=script?dirname(image.path):join(dirname(image.path),'deps');
  const sources=[row.target.src_path,relative(cwd,row.target.src_path),relative(dirname(row.manifest_path),row.target.src_path)]
    .filter(s=>s&&!s.startsWith('..')&&!/[\s\\]/.test(s));
  if(!sources.length)return [];
  try {
    if(realpathSync(dir)!==dir)return [];
    const names=script?[image.base+'.d']:readdirSync(dir).filter(n=>n.startsWith(image.crate+'-')&&/^[a-f0-9]{16}\.d$/.test(n.slice(image.crate.length+1)));
    const matches=[];
    for(const name of names){
      const dep=join(dir,name),binary=dep.slice(0,-2),declaration=readFreshCargoFile(dep,start,16*1024*1024);
      if(!declaration)continue;
      const lines=declaration.bytes.toString('utf8').split('\n');
      if(!sources.some(src=>[dep,binary].every(path=>lines.some(line=>line===path+': '+src||line.startsWith(path+': '+src+' ')))))continue;
      matches.push({dep,binary,declaration});
    }
    if(matches.length!==1)return [];
    const {dep,binary,declaration}=matches[0],primary=readFreshCargoFile(image.path,start),alias=readFreshCargoFile(binary,start);
    if(!primary||!alias||!primary.bytes.equals(alias.bytes))return [];
    const digest=fileDigest(primary.bytes),declarationDigest=fileDigest(declaration.bytes);
    return [[dep,declaration.stamp],[binary,alias.stamp]].map(([path,stamp])=>({path,stamp,imageStamp:primary.stamp,digest,declarationDigest}));
  }catch{return [];}
}

// Mach-O N_OSO (0x66) names the native linker's input. Read fixed-size
// nlist_64 blocks and just the referenced strings; avoid dumping all symbols.
function machoObjectPaths(fd,size,expectedType) {
  const header=readAt(fd,32,0),count=header.readUInt32LE(16),length=header.readUInt32LE(20);
  if(header.readUInt32LE(0)!==0xfeedfacf||header.readUInt32LE(4)!==0x100000c||
      header.readUInt32LE(12)!==expectedType||32+length>size||count>length/8)return [];
  let position=32;
  for(let i=0;i<count;i++){
    const cmd=readAt(fd,8,position),type=cmd.readUInt32LE(0),bytes=cmd.readUInt32LE(4);
    if(bytes<8||position+bytes>32+length)return [];
    if(type===2&&bytes===24){
      const table=readAt(fd,16,position+8),symbols=table.readUInt32LE(0),n=table.readUInt32LE(4);
      const strings=table.readUInt32LE(8),stringBytes=table.readUInt32LE(12);
      if(symbols+16*n>size||strings+stringBytes>size)return [];
      const paths=new Set();
      for(let base=0;base<n;base+=4096){
        const entries=readAt(fd,16*Math.min(n-base,4096),symbols+base*16);
        for(let at=0;at<entries.length;at+=16){
          if(entries[at+4]!==0x66)continue;
          const index=entries.readUInt32LE(at);
          if(index>=stringBytes)continue;
          const name=readAt(fd,Math.min(4096,stringBytes-index),strings+index),nul=name.indexOf(0);
          if(nul>0)paths.add(name.toString('utf8',0,nul));
        }
      }
      return [...paths];
    }
    position+=bytes;
  }
  return [];
}

// A linked file can come from any producer. Require the exact selected Cargo
// target, a new private physical occurrence, its direct linker name and that
// same Rust crate's emitted compilation-unit identity. Archive-member names,
// other inputs, old/shared files and unknown debug formats provide no claim.
function directRustInputs(row,request,image,start) {
  if(image.role==='binary'||!Array.isArray(request.cargo_debug_targets)||
      !request.cargo_debug_targets.some(t=>t.id===row.package_id&&t.name===row.target.name&&
        t.source===row.target.src_path&&t.manifest===row.manifest_path&&t.kind===row.target.kind.join(',')))return [];
  const {path:exe,base,crate,role}=image,dir=dirname(exe);
  let fd;
  try {
    if(realpathSync(exe)!==exe)return [];
    fd=openSync(exe,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    const image=fstatSync(fd,{bigint:true});
    if(!freshCargoFile(image,start))return [];
    const imageStamp=cargoStamp(image);
    const candidates=new Map();
    for(const path of machoObjectPaths(fd,Number(image.size),role==='proc-macro'?6:2)){
      if(dirname(path)!==dir||!basename(path).startsWith(base+'.'+crate+'.')||!path.endsWith('.rcgu.o')||
          !/^[a-f0-9]{16}-cgu\.[0-9]+\.rcgu\.o$/.test(basename(path).slice(base.length+crate.length+2)))continue;
      const stamp=lookup(path);
      if(stamp&&freshCargoFile(stamp,start)&&realpathSync(path)===path)candidates.set(path,cargoStamp(stamp));
    }
    if(!candidates.size)return [];
    const dump=spawnSync('/usr/bin/dwarfdump',['--debug-info','--recurse-depth=0',...candidates.keys()],
      {encoding:'utf8',maxBuffer:1024*1024});
    if(dump.status!==0||dump.error||imageStamp!==cargoStamp(fstatSync(fd,{bigint:true}))||
        imageStamp!==cargoStamp(lstatSync(exe,{bigint:true})))return [];
    const result=[];
    const blocks=dump.stdout.split(/^(.*):\tfile format Mach-O arm64$/m);
    for(let i=1;i<blocks.length;i+=2){
      const path=blocks[i],body=blocks[i+1],stamp=candidates.get(path);
      const unit=body.match(/DW_AT_name\s+\("([^"\n]+)"\)/)?.[1];
      const compDir=body.match(/DW_AT_comp_dir\s+\("([^"\n]+)"\)/)?.[1];
      const producer=body.match(/DW_AT_producer\s+\("([^"\n]+)"\)/)?.[1];
      if(!stamp||!unit||!compDir||!producer||!producer.includes(request.cargo_debug_compiler)||
          !body.includes('DW_LANG_Rust')||body.split('DW_TAG_compile_unit').length!==2)continue;
      const [source,identity]=unit.split('/@/');
      if(!source||!identity||resolve(compDir,source)!==row.target.src_path||
          (compDir!==request.cwd&&compDir!==dirname(row.manifest_path))||
          basename(path)!==base+'.'+identity+'.rcgu.o')continue;
      result.push({path,unit,producer,stamp,imageStamp});
    }
    return result;
  }catch{return [];}finally{if(fd!==undefined)closeSync(fd);}
}

// The public fixed result binds the compiler's observations. Sealing the
// physical slot under the same lock used for takeover prevents a subsequent
// build from inheriting files whose extents have been retired.
function sameFileObject(st,m) {
  return st.isFile() && String(st.dev)===m.device && String(st.ino)===m.inode &&
    String(st.birthtimeNs)===m.birth && st.uid===BigInt(process.getuid());
}

function stageFor(owner) {
  const parent=dirname(owner.path),path=join(parent,'cargo-release');
  mkdirSync(path,{mode:0o700});
  const fd=openSync(parent,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
  try{fsyncSync(fd);}finally{closeSync(fd);}
  return directoryIdentity(path);
}

function lookup(path) {
  try{return lstatSync(path,{bigint:true});}
  catch(error){if(error.code==='ENOENT')return null;throw error;}
}

// This private directory has one writer under the generation's marker lock.
function retirementStage(g) {
  const stage=join(dirname(g.owner.path),'cargo-release');
  if(!sameIdentity(directoryIdentity(stage),g.stage))throw Error('Changed Cargo release directory');
  return stage;
}

function checkCargoParent(m) {
  const parent=dirname(m.path);
  if(realpathSync(parent)!==parent)throw Error('Redirected Cargo output parent');
  const stat=lstatSync(parent,{bigint:true});
  if(!stat.isDirectory()||String(stat.dev)!==m.parent_device||String(stat.ino)!==m.parent_inode)
    throw Error('Cargo output parent changed');
}

function registeredCargoOutputs(report,g) {
  const claims=new Map();
  const selected=new Set((report.nextest_inventory?.binaries??[]).map(b=>b.binary_path));
  let completed=0;
  const captures=[...(report.steps??[]).map(step=>step.cargo_outputs),report.build?.cargo_outputs,
    report.installed_prerequisite?.build?.cargo_outputs,report.libtest_build?.cargo_outputs,report.installed?.build?.cargo_outputs,
    report.reference_parser?.cargo_outputs];
  if(report.benchmark) {
    const ref=report.benchmark;
    if(!report.installed||ref.path!==join(report.installed.directory,'benchmark-summary.json'))
      throw Error('Managed benchmark original is outside its installed prerequisite');
    const bytes=readFileSync(ref.path);
    if(fileDigest(bytes)!==ref.digest)throw Error('Managed benchmark original changed');
    captures.push(JSON.parse(bytes).libtest_build?.cargo_outputs);
  }
  for(const run of captures){
    if(!run||run.version!==1||run.generation!==g.id||run.owner!==g.owner.id||!run.complete)continue;
    completed++;
    const images=new Map();
    for(const m of run.members){
      if(!m.rust_codegen_input&&!m.compiler_alias&&(selected.has(m.path)||['binary','proc-macro','custom-build'].includes(m.native_image_role)))
        images.set(m.path,{stamp:[m.device,m.inode,m.birth,m.changed,m.modified,m.bytes,1].join('/'),role:m.native_image_role,pkg:m.package_id});
    }
    for(const m of run.members){
      if(typeof m.path!=='string'||(!m.path.startsWith(g.target+'/')&&
          !(g.export&&m.path.startsWith(g.export.target+'/'))))throw Error('Cargo member outside allocation');
      if(m.path===g.export?.selected)continue;
      const derived=m.rust_codegen_input??m.compiler_alias;
      if(derived){
        const image=images.get(derived.image);
        if(!image||image.stamp!==derived.image_stamp||image.pkg!==m.package_id||image.role!==derived.role)continue;
      }
      if(m.attribution&&m.selected_digest!==(report.binary_digest??report.installed_prerequisite?.binary_digest))continue;
      claims.set(m.path,m);
    }
  }
  return {claims,completed};
}

// Recover only this fixed member. An already missing original is an observation
// of absence. It is not counted as bytes released by this invocation.
function retireAnnouncedMember(g,m,chamber) {
  const stage=join(chamber,fileDigest(Buffer.from(m.path))), old=lookup(stage), source=lookup(m.path);
  if(old&&!sameFileObject(old,m))throw Error('Unexpected object held at '+stage);
  const checkParents=()=>{
    checkCargoParent(m);
    if(!sameIdentity(directoryIdentity(g.target),g.directory)||
        (g.export&&m.path.startsWith(g.export.target+'/')&&!sameIdentity(directoryIdentity(g.export.target),g.export.directory))||
        !sameIdentity(directoryIdentity(chamber),g.stage))
      throw Error('Cargo allocation or release parent changed');
  };
  checkParents();
  if(!old&&!source)return {state:'absent'};
  const sameData=st=>st&&sameFileObject(st,m)&&st.nlink===1n&&String(st.mtimeNs)===m.modified&&Number(st.size)===m.bytes;
  if(!old&&(!sameData(source)||String(source.ctimeNs)!==m.changed))
    throw Error('Output changed, replaced or shared after the native announcement');
  if(!old)renameSync(m.path,stage);
  checkParents();
  const moved=lookup(stage);
  // A different source may have arrived during rename. Never unlink it.
  if(!sameData(moved)){
    if(moved?.isFile()&&!lookup(m.path)){
      linkSync(stage,m.path);
      unlinkSync(stage);
      throw Error('Changed Cargo member restored to its original location');
    }
    throw Error('Changed Cargo member held at '+stage);
  }
  if(lookup(m.path))throw Error('A new file occupies the staged Cargo output path; both originals are held');
  // Only the already checked chamber entry is unlinked. A new link elsewhere
  // retains its own file data, including if created after the nlink check.
  unlinkSync(stage);
  return {state:'unlinked',bytes:m.bytes,referenced_allocation:Number(moved.blocks)*512};
}

export function retireCargoOutputs(path,digest) {
  const report=readTerminalReport(path,digest),g=report.build_generation;
  if(g?.retirement_version!==1)return undefined;
  const parent=dirname(path),compiler=report.compiler?.compiler?.digest;
  if(g.owner?.path!==join(parent,'retention.control')||g.owner.id!==report.input_generation.id||
      !sameIdentity(g.owner,report.input_generation)||!validDigest(compiler))throw Error('Unbound Cargo outcome');
  const owner=acquireRunGeneration(g.owner);
  if(owner.status==='acquired'){closeSync(owner.fd);return {status:'held',reason:'reader or open diagnosis',next:'ordinary reopen after last reader and diagnosis'};}
  if(!owner.retired)return {status:'held',reason:'input release incomplete',next:'ordinary reopen'};
  return retireVerifiedCargo(report,g,join(report.output.buildRoot,'installed-product-'+compiler));
}

function retireVerifiedCargo(report,g,root) {
  const mark=verifySlotPath(g,root);
  const f=openSync(mark,flags(exclusive)|constants.O_RDWR);
  try {
    if(!sameIdentity(identity(f),g.control))throw Error('Replaced Cargo marker');
    const live=slotHeader(g.id,g.owner.id),closing=Buffer.from(live),closed=Buffer.from(live);
    closing[0]=75;closed[0]=70;
    const actual=readFileSync(f);
    if(actual.equals(closed))return {status:'registered_members_closed',target:g.target,rechecked:false};
    if(!actual.equals(live)&&!actual.equals(closing))return {status:'superseded'};
    const {claims,completed}=registeredCargoOutputs(report,g);
    if(!completed)return {status:'held',target:g.target,reason:'no completed native build capture',next:'owner classification'};
    if(actual.equals(live)){writeAt(f,Buffer.from('K'),0);fsyncSync(f);}
    const chamber=retirementStage(g),holds=[],parents=new Set([chamber]);
    let bytes=0,allocated=0,absent=0;
    for(const m of claims.values()){
      try{
        const effect=retireAnnouncedMember(g,m,chamber);
        parents.add(dirname(m.path));
        if(effect.state==='absent')absent++;
        else{bytes+=effect.bytes;allocated+=effect.referenced_allocation;}
      }catch(error){holds.push({path:m.path,reason:String(error),next:'reopen this generation after owner resolution'});}
    }
    if(!holds.length){
      for(const dir of parents){
        const fd=openSync(dir,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
        try{fsyncSync(fd);}finally{closeSync(fd);}
      }
      writeAt(f,Buffer.from('F'),0);fsyncSync(f);
    }
    const out={status:holds.length?'partially_held':'registered_members_closed',target:g.target,registered:claims.size,
      bytes_unlinked:bytes,reference_allocated_bytes:allocated,previously_absent:absent,holds,
      remaining:'Unregistered contents stay at their original location.'};
    return out;
  } finally{closeSync(f);}
}

// Standalone Cargo tests use the same member effects and slot journal as a
// managed profile. Their original terminal is the pilot or benchmark report.
const standaloneNames=['pilot-summary.json','benchmark-summary.json'];

function standaloneOriginal(path) {
  if(!standaloneNames.includes(basename(path)))throw Error('Unknown standalone result');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NONBLOCK|constants.O_NOFOLLOW);
  try {
    const stamp=identity(fd),bytes=readFileSync(fd),report=JSON.parse(bytes),g=report.build_generation;
    if(!g)return null;
    if(g.owner.path!==join(dirname(path),'retention.control')||
        !sameIdentity(stamp,g.owner.result_file)||!sameIdentity(g.owner,report.input_generation)||
        g.owner.id!==report.input_generation.id||!validDigest(report.standalone_compiler)||
        !sameIdentity(directoryIdentity(dirname(path)),report.standalone_directory)||
        !sameIdentity(stamp,{device:String(lstatSync(path,{bigint:true}).dev),inode:String(lstatSync(path,{bigint:true}).ino)}))
      throw Error('Standalone result or generation identity differs');
    const pilot=basename(path)===standaloneNames[0];
    const verified=pilot?report.kind==='installed-pilot'&&report.producer_schema===1&&
      report.path===path&&['completed','failed'].includes(report.status):report.schema_version===2&&
      report.originals_complete===true&&Number.isFinite(report.elapsed_ms);
    if(!verified)throw Error('Standalone result is incomplete');
    fsyncSync(fd);
    const parent=openSync(dirname(path),constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
    try{fsyncSync(parent);}finally{closeSync(parent);}
    return {path,report,digest:fileDigest(bytes),g,pilot};
  } finally {closeSync(fd);}
}

export function closeStandaloneCargo(path,closedDiagnosis=null) {
  const current=standaloneOriginal(path);
  if(!current)return {status:'held',reason:'no owned standalone Cargo generation'};
  return retireStandaloneOriginal(current,closedDiagnosis);
}

function retireStandaloneOriginal(current,closedDiagnosis=null){
  const {path,report,digest,g,pilot}=current;
  if(closedDiagnosis!==null&&closedDiagnosis!==digest)throw Error('Standalone diagnosis digest differs');
  const commands=[...(report.steps??[]),report.libtest_build,report.run_path_test,report.test].filter(Boolean);
  if(!report.originals_complete||commands.some(row=>row.capture_complete===false||!Number.isInteger(row.status)||row.error))
    return {status:'held',reason:'standalone native execution or original inventory is unresolved',next:'recover the original native producer'};
  const acknowledged=diagnosisState(g.owner,digest,closedDiagnosis===digest);
  const successful=report.originals_complete===true&&(pilot?report.status==='completed'&&report.pass===true:
    !report.error&&report.test?.status===0&&report.run_path_witness?.passed===1&&
    (report.pass===true||report.benchmark?.diagnostic_only===true&&!report.benchmark.failures?.length));
  if(!successful&&!acknowledged)return {status:'held',reason:'open standalone diagnosis',
    next:'close diagnosis for the exact standalone result',path,digest};
  const closed=openRunGeneration(g.owner,true,(state,seal,finish)=>{
    if(state!=='R'){seal();finish();}
    return {status:'retired'};
  });
  if(closed.status==='busy')return {status:'held',reason:'active standalone reader',next:'ordinary reopen'};
  return retireVerifiedCargo(report,g,join(report.standalone_build_root,'installed-product-'+report.standalone_compiler));
}

export function startStandaloneCargo(path,report,buildRoot,compilerDigest,exportTarget,selectedBinary) {
  const directory=dirname(path),runRoot=dirname(directory),compilerRoot=join(buildRoot,'installed-product-'+compilerDigest);
  if(!validDigest(compilerDigest)||!standaloneNames.includes(basename(path)))throw Error('Unbound standalone Cargo producer');
  const prior=[],holds=[];
  for(const row of readdirSync(runRoot,{withFileTypes:true})){
    if(!row.isDirectory()||!/^installed-pilot-[A-Za-z0-9]{6}$/.test(row.name)||row.name===basename(directory))continue;
    for(const name of standaloneNames) {
      const oldPath=join(runRoot,row.name,name);
      if(!lookup(oldPath))continue;
      try{
        const old=standaloneOriginal(oldPath);
        if(!old){
          const intent=join(dirname(oldPath),transferName);
          if(lookup(intent))holds.push({path:oldPath,intent,reason:'unpublished standalone allocation',next:'recover the original producer'});
          continue;
        }
        if(old.report.standalone_build_root!==buildRoot||old.report.standalone_compiler!==compilerDigest)continue;
        const disposition=retireStandaloneOriginal(old);
        if(disposition.status==='registered_members_closed')prior.push({...old,verified:true,
          standalone_retired:true,cargo_output_retirement:disposition});
        else if(disposition.status!=='superseded')holds.push({path:oldPath,...disposition});
      }catch(error){holds.push({path:oldPath,reason:String(error),next:'recover the original standalone producer'});}
    }
  }
  mkdirSync(compilerRoot,{recursive:true,mode:0o700});directoryIdentity(compilerRoot);
  const run=createRunGeneration(join(directory,'retention.control'));
  try{
    const stamp=lstatSync(path,{bigint:true});
    const owner={...run.reference,result_file:{device:String(stamp.dev),inode:String(stamp.ino)}};
    const selected=selectBuildGeneration(compilerRoot,owner,prior);
    selected.reference.export={target:exportTarget,directory:directoryIdentity(exportTarget),selected:selectedBinary};
    Object.assign(report,{input_generation:owner,build_generation:selected.reference,standalone_compiler:compilerDigest,
      standalone_directory:directoryIdentity(directory),standalone_build_root:buildRoot,
      standalone_previous_result:selected.previous_result,standalone_holds:[...holds,...selected.retained]});
    const reader=acquireRunGeneration(owner);
    if(reader.status!=='acquired')throw Error('Standalone reader admission failed');
    return {fd:run.fd,readerFd:reader.fd,reference:selected.reference};
  }catch(error){closeSync(run.fd);throw error;}
}

export function bindStandaloneTerminal(run,report) {
  if(run)bindRunOutcome(run.fd,run.reference.owner,fileDigest(Buffer.from(JSON.stringify(report,null,2)+'\n')));
}

export function finishStandaloneCargo(path,run) {
  if(!run)return undefined;
  closeSync(run.readerFd);closeSync(run.fd);
  try{return closeStandaloneCargo(path);}
  catch(error){return {status:'held',path,reason:String(error),next:'ordinary reopening of the original standalone result'};}
}
