#!/usr/bin/env python3
"""
Bilal VIP — strip the password lock screen from an APK and re-sign it.

Only accepts APKs signed with a certificate listed in UNLOCK_ALLOWED_CERTS
(comma separated SHA-256 hex fingerprints of the signing certificate).

How it works
  1. Verify the input APK signature and certificate (uber-apk-signer -y).
  2. Decode with apktool (decode only; no aapt2 needed).
  3. Patch smali:
       - LockActivity: onCreate() -> super.onCreate() + unlock() + return
       - BilalGuard: startWatchdog / onActivityResume / forceLock -> no-op
  4. Re-assemble classes*.dex with smali.jar.
  5. Rebuild the APK in Python, keeping every original resource untouched
     (original AndroidManifest.xml / resources.arsc stay binary-identical),
     replacing only the dex files and dropping old signatures.
  6. Sign with the owner's keystore (uber-apk-signer).

Environment
  UNLOCK_ALLOWED_CERTS   required. e.g. "0812bc0d...,6a344de7..."
  UNLOCK_KEYSTORE        path to keystore (.jks)
  UNLOCK_KEYSTORE_ALIAS  key alias
  UNLOCK_KEYSTORE_PASS   keystore password
  UNLOCK_KEYSTORE_KEY_PASS  key password (defaults to UNLOCK_KEYSTORE_PASS)
  JAVA_BIN               optional java binary path (default: java)
  UNLOCK_SKIP_ZIPALIGN   "1" to skip zipalign (for non-x86 hosts)
"""
import argparse
import glob
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

BASE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(BASE, 'lib')
APKTOOL = os.path.join(LIB, 'apktool.jar')
SMALI = os.path.join(LIB, 'smali.jar')
SIGNER = os.path.join(LIB, 'uber-apk-signer.jar')

METHOD_RE = re.compile(r'(?ms)^\.method\s+([^\n]+?)[ \t]*\n(.*?)^\.end method[ \t]*$')
CLASS_RE = re.compile(r'(?m)^\.class\s+.*\s+(L[^;\s]+;)\s*$')
SUPER_RE = re.compile(r'(?m)^\.super\s+(L[^;\s]+;)\s*$')
SIG_ENTRY_RE = re.compile(r'^META-INF/(MANIFEST\.MF|.*\.(SF|RSA|DSA|EC))$', re.I)

GUARD_NOOP_SIGS = (
    'startWatchdog(Landroid/content/Context;)V',
    'onActivityResume(Landroid/app/Activity;)V',
    'forceLock(Landroid/content/Context;Ljava/lang/String;)V',
)


def fail(msg, code=2):
    sys.stderr.write('unlock: ' + msg + '\n')
    sys.exit(code)


def java_bin():
    j = os.environ.get('JAVA_BIN')
    if j and os.path.exists(j):
        return j
    w = shutil.which('java')
    if w:
        return w
    fail('java not found (install default-jre or set JAVA_BIN)')


def run(cmd, timeout=300):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, text=True)
        return p.returncode, p.stdout or '', p.stderr or ''
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout'


def allowed_certs():
    raw = os.environ.get('UNLOCK_ALLOWED_CERTS', '')
    out = [c.strip().lower() for c in raw.split(',') if c.strip()]
    if not out:
        fail('UNLOCK_ALLOWED_CERTS is not set')
    return out


def verify_signature(apk, allowed):
    rc, out, err = run([java_bin(), '-jar', SIGNER, '-y', '-a', apk])
    text = out + '\n' + err
    certs = [c.lower() for c in re.findall(r'SHA256:\s*([0-9a-fA-F]{64})', text)]
    if 'signature verified' not in text or not certs:
        fail('apk_not_signed_or_broken')
    if not any(c in allowed for c in certs):
        fail('certificate_not_allowed: ' + ','.join(certs))


def decode(apk, work):
    dec = os.path.join(work, 'dec')
    tmp = os.path.join(work, 'jtmp')
    os.makedirs(tmp, exist_ok=True)
    rc, out, err = run([java_bin(), '-Djava.io.tmpdir=' + tmp, '-jar', APKTOOL, 'd', '-f', '-o', dec, apk])
    if rc != 0:
        fail('apktool_decode_failed: ' + (err or out)[-400:])
    return dec


def smali_files(dec):
    for sd in sorted(glob.glob(os.path.join(dec, 'smali*'))):
        if not os.path.isdir(sd):
            continue
        for root, _, files in os.walk(sd):
            for f in files:
                if f.endswith('.smali'):
                    yield os.path.join(root, f)


def patch_tree(dec):
    lock_path = None
    lock_txt = None
    guard_path = None
    guard_txt = None
    for path in smali_files(dec):
        try:
            txt = open(path, encoding='utf-8').read()
        except OSError:
            continue
        if lock_path is None and 'unlocked:Z' in txt and re.search(r'(?m)^\.method\s+[^\n]*\bunlock\(\)V', txt):
            lock_path, lock_txt = path, txt
        if guard_path is None and ('startWatchdog(' in txt and 'onActivityResume(' in txt and 'forceLock(' in txt):
            guard_path, guard_txt = path, txt

    if not lock_path:
        fail('lock_screen_not_recognized (no LockActivity template found)')
    if not guard_path:
        fail('guard_not_recognized (no BilalGuard template found)')

    # ---- patch LockActivity ----
    m = CLASS_RE.search(lock_txt)
    s = SUPER_RE.search(lock_txt)
    if not m or not s:
        fail('bad_lock_class')
    self_desc = m.group(1)
    super_desc = s.group(1)

    unlock_kind = None
    for mm in METHOD_RE.finditer(lock_txt):
        hdr = mm.group(1)
        if re.search(r'\bunlock\(\)V', hdr):
            unlock_kind = 'invoke-direct' if hdr.lstrip().startswith('private') else 'invoke-virtual'
            break
    if not unlock_kind:
        fail('unlock_method_not_found')

    def repl_lock(mm):
        hdr = mm.group(1)
        if re.search(r'\bonCreate\(Landroid/os/Bundle;\)V', hdr) and 'static' not in hdr:
            return (
                '.method ' + hdr + '\n'
                '    .locals 1\n\n'
                '    invoke-super {p0, p1}, ' + super_desc + '->onCreate(Landroid/os/Bundle;)V\n\n'
                '    ' + unlock_kind + ' {p0}, ' + self_desc + '->unlock()V\n\n'
                '    return-void\n'
                '.end method'
            )
        return mm.group(0)

    new_lock, n = METHOD_RE.subn(repl_lock, lock_txt)
    if 'invoke-super {p0, p1}, ' + super_desc + '->onCreate' not in new_lock:
        fail('lock_oncreate_not_patched')
    open(lock_path, 'w', encoding='utf-8').write(new_lock)

    # ---- patch guard (BilalGuard) ----
    def repl_guard(mm):
        hdr = mm.group(1)
        for sig in GUARD_NOOP_SIGS:
            if hdr.endswith(sig) or re.search(r'\b' + re.escape(sig.split('(')[0]) + r'\(' + re.escape(sig.split('(', 1)[1]), hdr):
                return '.method ' + hdr + '\n    .locals 0\n\n    return-void\n.end method'
        return mm.group(0)

    new_guard, n2 = METHOD_RE.subn(repl_guard, guard_txt)
    if 'return-void' not in new_guard or n2 == 0:
        fail('guard_not_patched')
    open(guard_path, 'w', encoding='utf-8').write(new_guard)


def assemble(dec, work):
    out_map = {}
    for sd in sorted(glob.glob(os.path.join(dec, 'smali*'))):
        if not os.path.isdir(sd):
            continue
        base = os.path.basename(sd)
        if base == 'smali':
            dex_name = 'classes.dex'
        else:
            g = re.match(r'smali_classes(\d+)$', base)
            if not g:
                continue
            dex_name = 'classes%s.dex' % g.group(1)
        out = os.path.join(work, dex_name)
        tmp = os.path.join(work, 'jtmp')
        rc, so, se = run([java_bin(), '-Djava.io.tmpdir=' + tmp, '-jar', SMALI, 'assemble', sd, '-o', out])
        if rc != 0 or not os.path.exists(out):
            fail('smali_assemble_failed: ' + (se or so)[-400:])
        out_map[dex_name] = out
    if not out_map:
        fail('no_smali_dirs')
    return out_map


def _padding(pos, name, extra_total):
    # local header = 30 + name + extra ; data must start at 4-byte boundary
    need = (-(pos + 30 + len(name.encode('utf-8')) + extra_total)) % 4
    return need


def rebuild(orig_apk, dex_map, out_apk):
    with zipfile.ZipFile(orig_apk, 'r') as zin, zipfile.ZipFile(out_apk, 'w') as zout:
        for info in zin.infolist():
            name = info.filename
            if SIG_ENTRY_RE.match(name):
                continue
            data = None
            if name.endswith('.dex') and name in dex_map:
                with open(dex_map[name], 'rb') as f:
                    data = f.read()
            if data is None:
                data = zin.read(name)
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            if info.compress_type == zipfile.ZIP_STORED:
                # extra field header (id 0xD935) + payload p ; total extra = 4 + p
                pos = zout.fp.tell()
                p = _padding(pos, name, 4)
                zi.extra = struct.pack('<HH', 0xD935, p) + (b'\x00' * p)
            zout.writestr(zi, data)


def sign(apk, work):
    ks = os.environ.get('UNLOCK_KEYSTORE', '')
    alias = os.environ.get('UNLOCK_KEYSTORE_ALIAS', '')
    kpass = os.environ.get('UNLOCK_KEYSTORE_PASS', '')
    keypass = os.environ.get('UNLOCK_KEYSTORE_KEY_PASS', '') or kpass
    if not ks or not alias or not kpass:
        fail('keystore env not set (UNLOCK_KEYSTORE / _ALIAS / _PASS)')
    if not os.path.exists(ks):
        fail('keystore file missing: ' + ks)
    outdir = os.path.join(work, 'signed')
    os.makedirs(outdir, exist_ok=True)
    tmp = os.path.join(work, 'jtmp')
    cmd = [java_bin(), '-Djava.io.tmpdir=' + tmp, '-jar', SIGNER,
           '--apks', apk, '--ks', ks, '--ksAlias', alias,
           '--ksPass', kpass, '--ksKeyPass', keypass,
           '--allowResign', '--out', outdir]
    if os.environ.get('UNLOCK_SKIP_ZIPALIGN') == '1':
        cmd.append('--skipZipAlign')
    rc, so, se = run(cmd, timeout=300)
    text = so + '\n' + se
    if 'Successfully processed 1 APKs' not in text or 'errors' in text and 'Successfully processed 0 APKs' in text:
        fail('sign_failed: ' + text[-500:])
    outs = [os.path.join(outdir, f) for f in os.listdir(outdir) if f.endswith('.apk')]
    if not outs:
        fail('sign_output_missing: ' + text[-400:])
    return max(outs, key=os.path.getmtime)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--in', dest='inp', required=True)
    ap.add_argument('--out', dest='out', required=True)
    ap.add_argument('--keep-work', action='store_true')
    args = ap.parse_args()

    apk = os.path.abspath(args.inp)
    out = os.path.abspath(args.out)
    if not os.path.exists(apk):
        fail('input missing')
    allowed = allowed_certs()
    verify_signature(apk, allowed)

    work = tempfile.mkdtemp(prefix='bvip-unlock-')
    try:
        dec = decode(apk, work)
        patch_tree(dec)
        dex_map = assemble(dec, work)
        rebuilt = os.path.join(work, 'rebuilt.apk')
        rebuild(apk, dex_map, rebuilt)
        signed = sign(rebuilt, work)
        shutil.copyfile(signed, out)
        sys.stdout.write('ok\n')
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
