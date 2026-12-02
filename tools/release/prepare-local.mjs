// Build the single supported local archive or verify it against a trusted checksum and tag.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {chmodSync, closeSync, constants, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import {basename, dirname, isAbsolute, join, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {productEnvironment, selectArtifact} from '../architecture/installed-binary.mjs';
import {PIN} from '../architecture/runner.mjs';

const [action, tag, location, trustedChecksum, destination, ...extra] = process.argv.slice(2);
const lifecycle = ['install','check-install','remove'].includes(action);
const verify = action === 'verify' || lifecycle;
const root = realpathSync.native(lifecycle ? process.cwd() : fileURLToPath(new URL('../..', import.meta.url)));
assert((verify || action === 'build') && isAbsolute(location ?? '') && /^v[0-9][A-Za-z0-9.-]*$/.test(tag)
  && !extra.length && (verify ? /^[0-9a-f]{64}$/.test(trustedChecksum) : trustedChecksum === undefined)
  && (lifecycle ? isAbsolute(destination ?? '') : destination === undefined),
  'usage: build TAG /new/output | verify TAG /archive SHA256 | install|check-install|remove TAG /archive SHA256 /release/directory');

function run(exe, args, options = {}) {
  return execFileSync(exe, args, {cwd:root, encoding:'utf8', maxBuffer:128 << 20,
    stdio:['ignore','pipe','inherit'], ...options});
}
const git = (...args) => run('git', args).trim();
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const version = readFileSync(join(root,'crates/keelume-cli/Cargo.toml'),'utf8')
  .match(/^version = "([^"]+)"$/m)?.[1];
assert(version && (tag === 'v'+version || tag.startsWith('v'+version+'-')), 'tag must match the product version');
const ref = 'refs/tags/'+tag;
function checkedSource() {
  assert.equal(git('cat-file','-t',ref),'tag','select an annotated release tag');
  const commit = git('rev-parse','--verify',ref+'^{commit}');
  assert.equal(git('rev-parse','HEAD'),commit,'check out the exact tagged commit');
  assert.equal(git('status','--porcelain=v1','--untracked-files=all'),'', 'use a clean checkout');
  assert.equal(git('ls-files','--others','--ignored','--exclude-standard'),'','use a fresh checkout without ignored inputs');
  // Git status can omit a tracked file with skip-worktree or assume-unchanged.
  // Compare each actual build input to the tree; only regular files are distributable.
  const objectFormat = git('rev-parse','--show-object-format');
  const portableResources = {};
  let qualifications;
  const resourcePrefixes = ['skills/keelume/', 'tools/reference-evidence/'];
  const methods = ['MINIMAL_V1.md','OPERATIONS.md'].map(name => 'docs/exploration-policy/'+name);
  for (const row of run('git',['ls-tree','-r','-z',commit]).split('\0').filter(Boolean)) {
    const fields = /^(100644|100755) blob ([a-f0-9]+)\t([\s\S]+)$/.exec(row);
    assert(fields,'tag contains an unsupported file mode or link');
    const [,mode,oid,path] = fields;
    const fullPath=join(root,path), st=lstatSync(fullPath);
    assert(st.isFile() && realpathSync(fullPath)===fullPath && Boolean(st.mode & 0o111)===(mode==='100755'),
      'checkout type or mode differs from tag: '+path);
    const bytes=readFileSync(fullPath);
    const actual=createHash(objectFormat).update('blob '+bytes.length+'\0').update(bytes).digest('hex');
    assert.equal(actual,oid,'checkout bytes differ from tag: '+path);
    if (path === 'LICENSE' || methods.includes(path) || resourcePrefixes.some(prefix => path.startsWith(prefix))) {
      portableResources[path] = {bytes:bytes.length, sha256:sha(bytes), mode};
      if (path === 'tools/reference-evidence/qualification.json') qualifications = JSON.parse(bytes);
    }
  }
  assert.equal(portableResources.LICENSE?.mode, '100644', 'expected a regular, non-executable tagged LICENSE');
  const required = ['skills/keelume/SKILL.md', ...methods,
    ...['governance-workflow', 'engineering-guidance', 'recovery-and-handoff'].map(name => 'skills/keelume/references/'+name+'.md'),
    ...['README.md','format-fixtures.json','qualification.json','qualification.py'].map(name => 'tools/reference-evidence/'+name)];
  assert(qualifications,'missing reference Evidence qualification');
  for (const language of ['rust','python']) {
    const sources = qualifications.languages[language].sources;
    assert(Array.isArray(sources) && sources.length > 0, 'missing reference Evidence sources for '+language);
    for (const {path,digest} of sources) {
      assert.equal('sha256:'+portableResources['tools/reference-evidence/'+path]?.sha256,digest,
        'reference Evidence source differs from its qualification: '+path);
    }
  }
  for (const path of required) assert(Object.hasOwn(portableResources,path),'missing tagged resource: '+path);
  return {identity:{product:'keelume',version,source_commit:commit,source_tree:git('rev-parse',commit+'^{tree}'),
    source_tag:tag,target:PIN.host}, portableResources};
}
const selected = checkedSource();
const expected = selected.identity;
const name = 'keelume-'+tag.slice(1)+'-'+PIN.host+'.tar.gz';
const packageArchive = String.raw`
import gzip, sys, tarfile
from pathlib import Path
binary, license_file, archive, epoch = sys.argv[1:]
with open(archive, "xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
    with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
        for name, path, mode in (("keelume", binary, 0o755), ("LICENSE", license_file, 0o644)):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = Path(path).stat().st_size, mode, int(epoch)
            with open(path, "rb") as source:
                tar.addfile(info, source)
`;
const verifyArchive = String.raw`
import gzip, hashlib, io, sys, tarfile
from pathlib import Path
archive, target, digest, epoch, license_digest = sys.argv[1:]
packed = Path(archive).read_bytes()
if hashlib.sha256(packed).hexdigest() != digest:
    raise SystemExit("archive checksum differs")
raw = gzip.decompress(packed)
with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
    entries = tar.getmembers()
    expected = (("keelume", 0o755), ("LICENSE", 0o644))
    if len(entries) != len(expected):
        raise SystemExit("unexpected archive member list")
    offset = 0
    for item, (name, mode) in zip(entries, expected):
        if (item.name, item.type, item.mode, item.uid, item.gid, item.mtime, item.uname, item.gname, item.linkname, item.pax_headers) != (
                name, tarfile.REGTYPE, mode, 0, 0, int(epoch), "", "", "", {}):
            raise SystemExit("unexpected archive member or metadata")
        if item.offset != offset or item.offset_data != offset + 512 or raw[offset:offset + 512] != item.tobuf(format=tarfile.USTAR_FORMAT):
            raise SystemExit("unexpected archive member boundary")
        end = item.offset_data + item.size
        offset = (end + 511) // 512 * 512
        if any(raw[end:offset]):
            raise SystemExit("unexpected archive member padding")
    if len(raw) - offset < 1024 or any(raw[offset:]):
        raise SystemExit("unexpected archive trailer")
    if hashlib.sha256(tar.extractfile(entries[1]).read()).hexdigest() != license_digest:
        raise SystemExit("archive LICENSE differs from the tagged source")
    with open(target, "xb") as output:
        output.write(tar.extractfile(entries[0]).read())
`;
const epoch = git('show','-s','--format=%ct',expected.source_commit);
const installation = fileURLToPath(new URL('./portable_install.py', import.meta.url));
function verifyBytes(path, digest, privatePaths, temporaryDirectory) {
  const scratch = mkdtempSync(join(temporaryDirectory,'keelume-package-'));
  try {
    const executable = join(scratch,'keelume');
    run('python3',['-c',verifyArchive,path,executable,digest,epoch,selected.portableResources.LICENSE.sha256]);
    const bytes = readFileSync(executable);
    for (const prefix of privatePaths) assert(!bytes.includes(Buffer.from(prefix)),'binary contains a local build path');
    chmodSync(executable,0o755);
    const reply = JSON.parse(run(executable,['--json','--version'],{cwd:scratch}));
    assert.equal(reply.ok,true);
    assert.deepEqual(reply.data,expected,'extracted executable differs from the tagged source');
    const receipt = {archive_sha256:digest,executable_sha256:sha(bytes),executable_bytes:bytes.length,...expected,
      portable_resources:selected.portableResources};
    if (lifecycle) {
      return JSON.parse(run('python3',['-I','-B',installation,action,destination,root,executable],
        {input:JSON.stringify(receipt),stdio:['pipe','pipe','inherit']}));
    }
    return receipt;
  } finally {
    rmSync(scratch,{force:true,recursive:true});
  }
}
function observePathRemapping(executable, expectedFlags) {
  const directory = join(dirname(executable),'.fingerprint');
  const matches = readdirSync(directory,{withFileTypes:true})
    .filter(entry => entry.isDirectory() && /^keelume-cli-[0-9a-f]{16}$/.test(entry.name))
    .map(entry => join(directory,entry.name,'bin-keelume.json'))
    .filter(path => existsSync(path));
  assert(matches.length === 1,'expected one Cargo fingerprint for the keelume binary');
  const [path] = matches;
  assert(lstatSync(path).isFile() && realpathSync(path) === path,'unexpected Cargo fingerprint file');
  const bytes = readFileSync(path);
  const flags = JSON.parse(bytes).rustflags;
  assert(Array.isArray(flags) && flags.length === expectedFlags.length &&
    flags.every((flag,index) => flag === expectedFlags[index]),'Cargo path remaps differ from the release build');
  return {cargo_fingerprint_sha256:sha(bytes),remap_destinations:flags.map(flag => flag.slice(flag.lastIndexOf('=')+1))};
}

// Both inherited directory handles belong to this invocation. Cargo and all byte readers
// have exited. A replaced name is held for diagnosis, never recursively removed.
const retireBuild = String.raw`
import os, shutil, sys, tempfile

def require_original(path, fd):
    if not os.path.samestat(os.lstat(path), os.fstat(fd)):
        raise RuntimeError("release output directory changed: " + path)

os.fchdir(3)
require_original(sys.argv[1], 3)
require_original("build", 4)
if not shutil.rmtree.avoids_symlink_attacks:
    raise RuntimeError("safe build retirement unavailable")
# Detach the owned root from the ordinary build name before any removal.
stage = tempfile.mkdtemp(prefix=".retiring-", dir=".")
detached = os.path.join(stage, "build")
os.rename("build", detached)
require_original(detached, 4)
os.fchdir(4)
for entry in os.scandir("."):
    if entry.is_dir(follow_symlinks=False):
        shutil.rmtree(entry.name)
    else:
        os.unlink(entry.name)
os.fchdir(3)
require_original(detached, 4)
os.rmdir(detached)
os.rmdir(stage)
`;
function directoryIdentity(path) {
  const stat = statSync(path,{bigint:true});
  assert(stat.isDirectory(),'release remap roots must be directories');
  return stat.dev+':'+stat.ino;
}
// Relative Cargo settings are interpreted from the checkout, the cwd of the child.
const fromCheckout = path => isAbsolute(path) ? path : root+sep+path;
const common = [root,homedir(),process.env.CARGO_HOME,process.env.RUSTUP_HOME].filter(Boolean).map(fromCheckout);
if (verify) {
  console.log(JSON.stringify(verifyBytes(location,trustedChecksum,common,realpathSync.native(fromCheckout(tmpdir())))));
} else {
  assert(!existsSync(location),'choose a new output directory');
  const parent = realpathSync.native(dirname(location));
  const dest = join(parent,basename(location));
  const checkoutIdentity = directoryIdentity(root);
  for (let ancestor = parent; ; ancestor = dirname(ancestor)) {
    assert(directoryIdentity(ancestor) !== checkoutIdentity,'output must be outside the checkout');
    if (ancestor === dirname(ancestor)) break;
  }
  const sysroot = realpathSync.native(run('rustc',['+'+PIN.release,'--print','sysroot']).trim());
  const account = realpathSync.native(homedir());
  // Five inputs already exist. Resolve aliases before creating the sixth, the output.
  // Native realpath preserves symlink/.. traversal and the filesystem's actual casing.
  function inputRoot(setting) {
    try {
      return realpathSync.native(fromCheckout(setting));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      throw new Error('release remap inputs must exist separately from the new output directory');
    }
  }
  const cargoHome = inputRoot(process.env.CARGO_HOME || join(account,'.cargo'));
  const temporaryDirectory = inputRoot(tmpdir());
  const mappings = [[account,'/build/account'],[cargoHome,'/build/cargo'],[sysroot,'/build/rust'],
    [root,'/build/source'],[dest,'/build/output'],[temporaryDirectory,'/build/tmp']];
  // macOS can give a single directory two native realpaths via a firmlink.
  // The new output has no inode yet. Exclusive mkdir below acquires its distinct root.
  const identities = mappings.map(([path,to]) => to === '/build/output' ? 'new-output' : directoryIdentity(path));
  assert(new Set(identities).size === mappings.length,
    'release path remaps require six distinct physical roots');
  mkdirSync(dest,{mode:0o700});
  const build = join(dest,'build');
  mkdirSync(build,{mode:0o700});
  const directoryFlags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
  const destinationHandle = openSync(dest,directoryFlags);
  const buildHandle = openSync(build,directoryFlags);
  const output = join(dest,name);
  const compiler = realpathSync(join(sysroot,'bin/rustc'));
  const vv = run(compiler,['-vV']);
  for (const [key,value] of [['release',PIN.release],['host',PIN.host],['commit-hash',PIN.commit]])
    assert(vv.split('\n').includes(key+': '+value),'unexpected compiler '+key);

  const flags = mappings.map(([path,to])=>'--remap-path-prefix='+path+'='+to);
  const env = {...process.env,...productEnvironment(build,compiler),CARGO_HOME:cargoHome,TMPDIR:temporaryDirectory,
    CARGO_ENCODED_RUSTFLAGS:flags.join('\x1f'),
    KEELUME_RELEASE_COMMIT:expected.source_commit,KEELUME_RELEASE_TREE:expected.source_tree,
    KEELUME_RELEASE_TAG:tag,KEELUME_RELEASE_TARGET:PIN.host};
  for (const key of Object.keys(env)) if(env[key] === null) delete env[key];
  const cargo = (...args) => run('cargo',['+'+PIN.release,...args],{env});
  const meta = JSON.parse(cargo('metadata','--offline','--locked','--no-deps','--format-version','1'));
  const pkg = meta.packages.find(p=>p.manifest_path === join(root,'crates/keelume-cli/Cargo.toml') && meta.workspace_members.includes(p.id));
  assert(pkg && pkg.version === version,'workspace CLI package mismatch');
  const stdout = cargo('build','--offline','--locked','--release','--target',PIN.host,
    '-p','keelume-cli','--bin','keelume','--message-format=json-render-diagnostics');
  const artifact = selectArtifact(stdout,pkg,build);
  assert(lstatSync(artifact.executable).isFile());
  const pathRemapping = observePathRemapping(artifact.executable,flags);
  assert.deepEqual(checkedSource(),selected);
  // The package stays in the private build directory until its complete bytes verify.
  const candidate = join(build,name);
  run('python3',['-c',packageArchive,artifact.executable,join(root,'LICENSE'),candidate,epoch]);
  const bytes = readFileSync(candidate), digest = sha(bytes);
  const observation = verifyBytes(candidate,digest,[...new Set([...common,...mappings.map(([p])=>p)])],temporaryDirectory);
  assert.equal(observation.executable_sha256,sha(readFileSync(artifact.executable)));
  writeFileSync(output,bytes,{flag:'wx'});
  assert.equal(sha(readFileSync(output)),digest);
  const checksum = digest+'  '+name+'\n';
  writeFileSync(output+'.sha256',checksum,{flag:'wx'});
  assert.equal(readFileSync(output+'.sha256','utf8'),checksum);
  const result = {...observation,archive:output,compiler:vv.trim(),compiler_sha256:sha(readFileSync(compiler)),
    path_remapping:pathRemapping};
  // Deliver the final reader's evidence before retirement can be interrupted.
  writeFileSync(1,JSON.stringify(result)+'\n');
  run('python3',['-c',retireBuild,dest],{stdio:['ignore','pipe','inherit',destinationHandle,buildHandle]});
  closeSync(buildHandle);
  closeSync(destinationHandle);
}
