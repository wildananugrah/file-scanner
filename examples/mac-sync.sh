#!/bin/bash
# Sync helper for docker-compose.override.yml (Docker Desktop on macOS).
#
# The scanner's Landlock sandbox cannot use folders shared from the Mac, so the demo folders
# stay in the Docker volume. This loop copies scan output out to the Mac:
#   demo/clean, demo/rejected  ->  ./data/clean, ./data/rejected   (each file once)
#
# Files go in through the API instead: put them in ./data/inbox and call GET /scan.
set -u
VOL=/data/uploads/demo
MAC=/mac
SYNCED=$MAC/.synced          # files already copied out, so deleting one on the Mac sticks
mkdir -p "$MAC/inbox" "$MAC/clean" "$MAC/rejected"
touch "$SYNCED"
echo "sync started: scanner clean/ and rejected/ -> ./data/clean, ./data/rejected"

while :; do
  for d in clean rejected; do
    while IFS= read -r -d '' f; do
      name=${f##*/}
      grep -qxF "$d/$name" "$SYNCED" && continue
      if cp "$f" "$MAC/$d/.$name.part" && mv "$MAC/$d/.$name.part" "$MAC/$d/$name"; then
        echo "$d/$name" >> "$SYNCED"; echo "copied out: $d/$name"
      fi
    done < <(find "$VOL/$d" -maxdepth 1 -type f -print0)
  done
  sleep 2
done
