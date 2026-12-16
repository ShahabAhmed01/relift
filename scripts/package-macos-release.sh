#!/usr/bin/env bash
# Sign the enclosed Mach-O code first, then create and verify the final assets.
# Certificate/keychain material lives only in RUNNER_TEMP and is removed on exit.
set -euo pipefail

mode="${1:?usage: package-macos-release.sh cli|gui --...}"
shift

binary=""
archive=""
source_root=""
app=""
dist=""
dmg_name=""
archive_name=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) binary="${2:?missing --binary value}"; shift 2 ;;
    --archive) archive="${2:?missing --archive value}"; shift 2 ;;
    --source-root) source_root="${2:?missing --source-root value}"; shift 2 ;;
    --app) app="${2:?missing --app value}"; shift 2 ;;
    --dist) dist="${2:?missing --dist value}"; shift 2 ;;
    --dmg-name) dmg_name="${2:?missing --dmg-name value}"; shift 2 ;;
    --archive-name) archive_name="${2:?missing --archive-name value}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

identity="${APPLE_DEVELOPER_ID_IDENTITY:-}"
certificate="${APPLE_CERTIFICATE:-}"
certificate_password="${APPLE_CERTIFICATE_PASSWORD:-}"
apple_id="${APPLE_ID:-}"
apple_password="${APPLE_PASSWORD:-}"
team_id="${APPLE_TEAM_ID:-}"

signing=false
if [[ -n "$identity" || -n "$certificate" || -n "$certificate_password" ]]; then
  if [[ -z "$identity" || -z "$certificate" ]]; then
    echo "macOS signing requires both APPLE_DEVELOPER_ID_IDENTITY and APPLE_CERTIFICATE." >&2
    exit 1
  fi
  signing=true
fi

notarizing=false
if [[ -n "$apple_id" || -n "$apple_password" || -n "$team_id" ]]; then
  if [[ "$signing" != true ]]; then
    echo "Apple notarization credentials require macOS signing to be configured." >&2
    exit 1
  fi
  if [[ -z "$apple_id" || -z "$apple_password" || -z "$team_id" ]]; then
    echo "Notarization requires APPLE_ID, APPLE_PASSWORD, and APPLE_TEAM_ID together." >&2
    exit 1
  fi
  notarizing=true
fi

work="$(mktemp -d "${RUNNER_TEMP:?RUNNER_TEMP is required}/relift-macos-release.XXXXXX")"
keychain="$work/signing.keychain-db"
keychain_password=""

cleanup() {
  status=$?
  trap - EXIT
  if [[ "$signing" == true && -f "$keychain" ]]; then
    security delete-keychain "$keychain" || status=$?
  fi
  rm -rf "$work" || status=$?
  exit "$status"
}
trap cleanup EXIT

if [[ "$signing" == true ]]; then
  certificate_path="$work/certificate.p12"
  printf '%s' "$certificate" | base64 -D > "$certificate_path"
  if [[ ! -s "$certificate_path" ]]; then
    echo "The Apple signing certificate decoded to an empty file." >&2
    exit 1
  fi
  keychain_password="$(openssl rand -hex 32)"
  security create-keychain -p "$keychain_password" "$keychain"
  security set-keychain-settings -lut 21600 "$keychain"
  security unlock-keychain -p "$keychain_password" "$keychain"
  security import "$certificate_path" -k "$keychain" \
    -P "$certificate_password" -T /usr/bin/codesign
  rm -f "$certificate_path"
  security set-key-partition-list -S apple-tool:,apple: -s \
    -k "$keychain_password" "$keychain"
  if ! security find-identity -v -p codesigning "$keychain" | grep -F "$identity"; then
    echo "The requested Developer ID identity is not present in the temporary keychain." >&2
    exit 1
  fi
else
  echo "No Apple Developer ID certificate configured; using unsigned macOS artifacts."
fi

sign_target() {
  local target="$1"
  local entitlements="${2:-}"
  local arguments=(
    --sign "$identity"
    --keychain "$keychain"
    --force
    --options runtime
    --timestamp
  )
  if [[ -n "$entitlements" ]]; then
    arguments+=(--entitlements "$entitlements")
  fi
  codesign "${arguments[@]}" "$target"
}

notary_submit() {
  local package="$1"
  xcrun notarytool submit "$package" \
    --apple-id "$apple_id" \
    --password "$apple_password" \
    --team-id "$team_id" \
    --wait
}

case "$mode" in
  cli)
    if [[ -z "$binary" || -z "$archive" || -z "$source_root" ]]; then
      echo "cli mode requires --binary, --archive, and --source-root." >&2
      exit 2
    fi
    if [[ ! -f "$binary" ]]; then
      echo "CLI binary does not exist: $binary" >&2
      exit 1
    fi
    if [[ "$(file -b "$binary")" != *Mach-O* ]]; then
      echo "CLI signing input is not a Mach-O binary: $binary" >&2
      exit 1
    fi

    if [[ "$signing" == true ]]; then
      sign_target "$binary" "$(dirname "$0")/macos-entitlements.plist"
      codesign --verify --strict --verbose=2 "$binary"
    fi

    mkdir -p "$(dirname "$archive")"
    tar -czf "$archive" \
      -C "$(dirname "$binary")" "$(basename "$binary")" \
      -C "$source_root" LICENSE README.md THIRD_PARTY_NOTICES.md licenses

    if [[ "$notarizing" == true ]]; then
      # notarytool accepts ZIP, not tar.gz. The signed Mach-O itself is
      # notarized; tar.gz cannot carry a stapled ticket.
      ditto -c -k --keepParent "$binary" "$work/relift-cli.zip"
      notary_submit "$work/relift-cli.zip"
      echo "Apple accepted the signed CLI for notarization; tar.gz has no stapled ticket."
    fi

    gzip -t "$archive"
    mkdir -p "$work/archive-check"
    tar -xzf "$archive" -C "$work/archive-check"
    cmp "$binary" "$work/archive-check/$(basename "$binary")"
    for required in LICENSE README.md THIRD_PARTY_NOTICES.md licenses; do
      if [[ ! -e "$work/archive-check/$required" ]]; then
        echo "CLI archive is missing $required." >&2
        exit 1
      fi
    done
    if [[ "$signing" == true ]]; then
      codesign --verify --strict --verbose=2 "$work/archive-check/$(basename "$binary")"
    fi
    ;;

  gui)
    if [[ -z "$app" || -z "$dist" || -z "$dmg_name" || -z "$archive_name" ]]; then
      echo "gui mode requires --app, --dist, --dmg-name, and --archive-name." >&2
      exit 2
    fi
    if [[ ! -d "$app" || ! -f "$app/Contents/Info.plist" ]]; then
      echo "GUI app bundle does not exist: $app" >&2
      exit 1
    fi
    mkdir -p "$dist"

    if [[ "$signing" == true ]]; then
      executable_name="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$app/Contents/Info.plist")"
      main_executable="$app/Contents/MacOS/$executable_name"
      # Sign nested Mach-O files before signing the enclosing app. Tauri's
      # normal bundle has no helpers, but this also covers embedded dylibs.
      while IFS= read -r -d '' candidate; do
        if [[ "$candidate" == "$main_executable" ]]; then
          continue
        fi
        if [[ "$(file -b "$candidate")" == *Mach-O* ]]; then
          sign_target "$candidate"
        fi
      done < <(find "$app" -type f -print0)
      sign_target "$app" "$(dirname "$0")/macos-entitlements.plist"
      codesign --verify --deep --strict --verbose=2 "$app"
    fi

    if [[ "$notarizing" == true ]]; then
      ditto -c -k --keepParent "$app" "$work/relift-app.zip"
      notary_submit "$work/relift-app.zip"
      xcrun stapler staple "$app"
      xcrun stapler validate "$app"
    fi

    # Rebuild both distributed containers from the final signed/stapled app;
    # never publish Tauri's pre-signing DMG or app archive.
    dmg_root="$work/dmg-root"
    mkdir -p "$dmg_root"
    ditto "$app" "$dmg_root/$(basename "$app")"
    ln -s /Applications "$dmg_root/Applications"
    hdiutil create -volname Relift -srcfolder "$dmg_root" -ov -format UDZO "$dist/$dmg_name"
    if [[ "$notarizing" == true ]]; then
      notary_submit "$dist/$dmg_name"
      xcrun stapler staple "$dist/$dmg_name"
      xcrun stapler validate "$dist/$dmg_name"
    fi
    hdiutil verify "$dist/$dmg_name"

    tar -czf "$dist/$archive_name" -C "$(dirname "$app")" "$(basename "$app")"
    gzip -t "$dist/$archive_name"
    mkdir -p "$work/archive-check"
    tar -xzf "$dist/$archive_name" -C "$work/archive-check"
    diff -r "$app" "$work/archive-check/$(basename "$app")"
    if [[ "$signing" == true ]]; then
      codesign --verify --deep --strict --verbose=2 "$work/archive-check/$(basename "$app")"
    fi
    ;;

  *)
    echo "Mode must be cli or gui, not $mode." >&2
    exit 2
    ;;
esac

echo "macOS $mode assets packaged and verified."
