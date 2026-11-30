#!/usr/bin/env bash
# Rebuild all v$VERSION binaries, repackage every download, upload to the GitHub release
# and the VDS downloads folder. Usage: scripts/publish_release_assets.sh v4.1.0
set -euo pipefail
V="${1:?usage: $0 vX.Y.Z}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin"; D="$BIN/dist-$V"; O="$BIN/releases/$V"
mkdir -p "$O" "$D"/{linux,mac,win,minerwin,walletwin,pkg}
for t in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do
  os=${t%/*}; a=${t#*/}; ext=""; [ "$os" = windows ] && ext=.exe; out="$BIN/winex-$V-$os-$a"; mkdir -p "$out"
  (cd "$ROOT/cmd/winex-node" && GOOS=$os GOARCH=$a CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$out/winex-node$ext" .)
  cg=0; [ "$t" = linux/amd64 ] && cg=1   # Linux x86_64 miner links OpenCL for GPU mining
  (cd "$ROOT/cmd/winex-miner" && GOOS=$os GOARCH=$a CGO_ENABLED=$cg go build -trimpath -ldflags="-s -w" -o "$out/winex-miner$ext" .)
  lf="-s -w"; [ "$os" = windows ] && lf="-s -w -H=windowsgui"
  (cd "$ROOT/cmd/winex-wallet" && GOOS=$os GOARCH=$a CGO_ENABLED=0 go build -trimpath -ldflags="$lf" -o "$out/winex-wallet$ext" .)
done
L="$BIN/winex-$V-linux-amd64"; W="$BIN/winex-$V-windows-amd64"
cp "$L/winex-node" "$D/linux/WINEX_Node_Linux"; cp "$L/winex-miner" "$D/linux/WINEX_Miner_Linux"; cp "$L/winex-wallet" "$D/linux/WINEX_Wallet_Linux"
cp "$ROOT/scripts/install.sh" "$ROOT/README.md" "$D/linux/"
cp "$D"/linux/WINEX_{Node,Miner,Wallet}_Linux "$D/pkg/"
for a in amd64 arm64; do for c in node miner wallet; do C="$(tr a-z A-Z <<<"${c:0:1}")${c:1}"; cp "$BIN/winex-$V-darwin-$a/winex-$c" "$D/mac/WINEX_${C}_mac_$a"; done; done
cp "$ROOT/scripts/install_mac.sh" "$ROOT/README.md" "$D/mac/"
cp "$W/winex-wallet.exe" "$D/win/WINEX_Wallet.exe"; cp "$W/winex-node.exe" "$D/win/WINEX_Node.exe"; cp "$W/winex-miner.exe" "$D/win/WINEX_Miner.exe"; cp "$ROOT/README.md" "$D/win/"
cp "$W/winex-miner.exe" "$ROOT/README.md" "$D/minerwin/"; mv -f "$D/minerwin/winex-miner.exe" "$D/minerwin/WINEX_Miner.exe"
cp "$W/winex-wallet.exe" "$ROOT/README.md" "$D/walletwin/"; mv -f "$D/walletwin/winex-wallet.exe" "$D/walletwin/WINEX_Wallet.exe"
chmod +x "$D"/linux/* "$D"/mac/* "$D"/pkg/WINEX_*
cd "$BIN"
for a in amd64 arm64; do tar czf "$O/winex-$V-linux-$a.tar.gz" "winex-$V-linux-$a/winex-node" "winex-$V-linux-$a/winex-wallet" "winex-$V-linux-$a/winex-miner"; done
rm -f "${O:?}/winex-$V-windows-amd64.zip"; zip -q "$O/winex-$V-windows-amd64.zip" "winex-$V-windows-amd64/" "winex-$V-windows-amd64/winex-node.exe" "winex-$V-windows-amd64/winex-wallet.exe" "winex-$V-windows-amd64/winex-miner.exe"
for pair in linux:WINEX_Linux_Suite.zip mac:WINEX_macOS_Suite.zip win:WINEX_Windows_Suite.zip minerwin:WINEX_Miner_Windows.zip walletwin:WINEX_Windows_Wallet.zip; do
  d=${pair%%:*}; z=${pair#*:}; rm -f "${O:?}/${z:?}"; (cd "$D/$d" && zip -q "$O/$z" *)
done
(cd "$D/pkg" && tar czf "$O/WINEX_Linux_Package.tar.gz" *)
cd "$O"; sha256sum winex-$V-* WINEX_* > SHA256SUMS.txt
gh release upload "$V" --repo WinexCoin/winex-core --clobber winex-$V-* WINEX_* SHA256SUMS.txt
K=(-i "$HOME/.ssh/vds_hk_key" -o BatchMode=yes)
scp -q "${K[@]}" WINEX_* "$D/linux/WINEX_Node_Linux" "$D/linux/WINEX_Miner_Linux" "$D/linux/WINEX_Wallet_Linux" \
  "$D/win/WINEX_Wallet.exe" "$D/win/WINEX_Node.exe" "$D/win/WINEX_Miner.exe" "$D/mac/WINEX_Wallet_mac_amd64" "$D/mac/WINEX_Wallet_mac_arm64" \
  ubuntu@130.61.60.162:/home/ubuntu/dl_stage_new/ 2>/dev/null || { ssh "${K[@]}" ubuntu@130.61.60.162 'mkdir -p ~/dl_stage_new'; scp -q "${K[@]}" WINEX_* "$D/linux/WINEX_Node_Linux" "$D/linux/WINEX_Miner_Linux" "$D/linux/WINEX_Wallet_Linux" "$D/win/WINEX_Wallet.exe" "$D/win/WINEX_Node.exe" "$D/win/WINEX_Miner.exe" "$D/mac/WINEX_Wallet_mac_amd64" "$D/mac/WINEX_Wallet_mac_arm64" ubuntu@130.61.60.162:/home/ubuntu/dl_stage_new/; }
ssh "${K[@]}" ubuntu@130.61.60.162 'cd ~/winex-node/downloads && B=~/backups/pre_publish_$(date +%Y%m%d_%H%M%S) && mkdir -p $B && for f in $(ls ~/dl_stage_new); do [ -f "$f" ] && cp -p "$f" $B/; mv -f ~/dl_stage_new/$f ./$f; done && rmdir ~/dl_stage_new && chmod +x WINEX_*_Linux WINEX_*.exe WINEX_Wallet_mac_* && echo "VDS downloads updated (backup $B)"'
echo "published $V"
