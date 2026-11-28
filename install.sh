#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1

ROOT_FP="D2:6D:2D:02:31:B7:C3:9F:92:CC:73:85:12:BA:54:10:35:19:E4:40:5D:68:B5:BD:70:3E:97:88:CA:8E:CF:31"
CA_CN="FSBsosiPISUN"
CA_O="Kotyara"
LIST="domains.txt"
BURN=0
for a in "$@"; do
  case "$a" in
    --burn-key) BURN=1 ;;
    *) LIST="$a" ;;
  esac
done

say() { printf '\n==> %s\n' "$*"; }
run() { printf '    $ %s\n' "$*"; "$@"; }

command -v openssl >/dev/null || { echo "openssl not found"; exit 1; }
[ -f "$LIST" ] || { echo "domain list not found: $LIST"; exit 1; }

say "check pinned Минцифры root fingerprint"
fp=$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2)
[ "$fp" = "$ROOT_FP" ] || { echo "root.pem fingerprint mismatch: $fp"; exit 1; }
printf '    ok: %s\n' "$fp"

say "cross-check root against official gu-st.ru copy"
if curl -fsSL -o .official.cer "https://gu-st.ru/content/Other/doc/russian_trusted_root_ca.cer"; then
  fp2=$(openssl x509 -in .official.cer -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
  if [ "$fp2" = "$ROOT_FP" ]; then
    echo "    ok: official copy matches"
  else
    echo "    official copy MISMATCH ($fp2) - refusing to continue"
    exit 1
  fi
else
  echo "    gu-st.ru unreachable, pinned fingerprint only"
fi

if [ ! -f my-ca.pem ] || [ ! -f my-ca.key ]; then
  say "generate local root CA ($CA_CN)"
  run openssl req -x509 -newkey rsa:4096 -nodes -keyout my-ca.key -out my-ca.pem -days 3650 -subj "/CN=$CA_CN/O=$CA_O"
else
  say "reuse existing my-ca.pem"
fi

say "issue cross certificate with nameConstraints ($(grep -c . "$LIST") domains)"
NC=$(awk 'NF {printf "permitted;DNS:%s,", $1}' "$LIST")
cat > .x.cnf <<EOF
[x]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
nameConstraints = critical,${NC}excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0
EOF
run openssl x509 -in root.pem -CA my-ca.pem -CAkey my-ca.key -clrext -set_serial "0x$(openssl rand -hex 8)" -days 3650 -extfile .x.cnf -extensions x -out cross.crt

OS="$(uname -s)"
case "$OS" in
  MINGW*|MSYS*|CYGWIN*)
    W=$(cygpath -w "$PWD")
    say "install into Windows CurrentUser store"
    printf '    $ certutil -delstore -user Root "%s" (ignore failure)\n' "$CA_CN"
    certutil -delstore -user Root "$CA_CN" >/dev/null 2>&1 || true
    powershell -NoProfile -Command "Get-ChildItem 'Cert:\\CurrentUser\\CA' | Where-Object {\$_.Issuer -like '*$CA_CN*'} | Remove-Item" >/dev/null 2>&1 || true
    run certutil -addstore -user Root "$W\\my-ca.pem"
    run certutil -addstore -user CA "$W\\cross.crt"
    ;;
  Darwin)
    say "install into login keychain"
    K=~/Library/Keychains/login.keychain-db
    run security add-trusted-cert -r trustRoot -p ssl -k "$K" my-ca.pem
    run security add-certificates -k "$K" cross.crt
    ;;
  Linux)
    say "install into system trust store"
    if [ -d /usr/local/share/ca-certificates ]; then
      run sudo cp my-ca.pem /usr/local/share/ca-certificates/scoped-ru-localca.crt
      run sudo cp cross.crt /usr/local/share/ca-certificates/scoped-ru-cross.crt
      run sudo update-ca-certificates
    else
      run sudo cp my-ca.pem /etc/pki/ca-trust/source/anchors/scoped-ru-localca.crt
      run sudo cp cross.crt /etc/pki/ca-trust/source/anchors/scoped-ru-cross.crt
      run sudo update-ca-trust
    fi
    ;;
esac

say "verify live TLS chains"
rootder=$(openssl x509 -in root.pem -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
ok=0; total=0
for h in $(grep -x -F -f - "$LIST" <<'PROBES'
sberbank.ru
vtb.ru
tbank.ru
nalog.ru
gosuslugi.ru
nspk.ru
ptsecurity.com
voskhod.ru
PROBES
); do
  rm -f .c-*.pem .leaf.pem .bundle.pem
  echo | timeout 15 openssl s_client -connect "$h:443" -servername "$h" -showcerts 2>/dev/null \
    | awk -v d="$PWD" '/BEGIN CERTIFICATE/{f=1;b=""} f{b=b $0 "\n"} /END CERTIFICATE/{f=0; printf "%s", b > (d "/.c-" ++i ".pem")}'
  [ -f .c-1.pem ] || { printf '    %s: unreachable, skip\n' "$h"; rm -f .c-*.pem; continue; }
  mv .c-1.pem .leaf.pem
  : > .bundle.pem
  for f in .c-*.pem; do
    [ -f "$f" ] || continue
    hfp=$(openssl x509 -in "$f" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
    [ "$hfp" = "$rootder" ] || cat "$f" >> .bundle.pem
  done
  cat cross.crt >> .bundle.pem
  total=$((total+1))
  if openssl verify -CAfile my-ca.pem -untrusted .bundle.pem .leaf.pem >/dev/null 2>&1; then
    printf '    %s: OK\n' "$h"; ok=$((ok+1))
  else
    printf '    %s: FAIL (host may not use the RU chain, that is fine)\n' "$h"
  fi
  rm -f .c-*.pem .leaf.pem .bundle.pem
done
echo "==> verified $ok/$total"

rm -f .official.cer .x.cnf

if [ "$BURN" = "1" ]; then
  say "burn CA private key"
  run rm -f my-ca.key
else
  echo
  echo "my-ca.key still exists: anyone holding it can sign anything under your root."
  echo "delete it with: rm my-ca.key   (or rerun: ./install.sh --burn-key)"
fi

echo
echo "done. restart your browser."
