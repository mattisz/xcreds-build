#!/bin/bash
# Local equivalent of .github/workflows/release-freeipa.yml, GENERATED from it (do not edit by hand;
# regenerate if the workflow changes). Differences from CI: uses the signing identities, provisioning
# profiles and Xcode account already on this Mac, and skips notarization (not needed to install a
# package built on the same machine).
#
# Usage: ./build-local.sh ['tag-5.11(9300)']
set -eo pipefail
TAG="${1:-tag-5.11(9300)}"
export GITHUB_WORKSPACE="$(cd "$(dirname "$0")" && pwd)"
export BUNDLE_ID_PREFIX="net.mattisz"
export id_full="Matthew Tiszenkel (FWTL2ZW5G7)"
id=$(echo "$id_full" | sed -E 's/^.*\((.*)\).*$/\1/')
export DEVELOPER_DIR=/Applications/Xcode_26.0.1.app/Contents/Developer
OUT="$GITHUB_WORKSPACE/dist/$(date +%Y%m%d-%H%M%S)"
WORK=$(mktemp -d /tmp/xcreds-local-build.XXXXXX)
mkdir -p "$OUT"
echo "work dir: $WORK   output: $OUT"
cd "$WORK"

# Clone repo
echo "cloning repos"
git clone https://github.com/twocanoes/xcreds.git
cd xcreds
git checkout "tags/$TAG" -b build

# Submodules (moved to GitLab as of 5.10/5.11; productlicense is private, so only init tcsopensourcetools)
git submodule set-url tcsopensourcetools https://gitlab.com/twocanoes/tcsopensourcetools.git
git submodule update --init --recursive tcsopensourcetools

# Fix bundle ID & signing team
echo "fixing bundle id and signing team"
grep -RlI 'com\.twocanoes' . | sed -e 's_\(.*\)_"\1"_g' | xargs gsed -i "s/com\.twocanoes/$BUNDLE_ID_PREFIX/g"
grep -RlI 'UXP6YEHSPW' . | sed -e 's_\(.*\)_"\1"_g' | xargs gsed -i "s/UXP6YEHSPW/$id/g"

# Rename files with bundleid
find . -iname '*com.twocanoes*' -exec bash -c 'old="$1"; new=$(printf "%s\n" "$old" | sed "s/com\.twocanoes/$2/"); mv "$old" "$new"' _ {} "$BUNDLE_ID_PREFIX" \;

# Replace the private ProductLicense module (source submodule since 5.11) with local stand-ins
echo "stubbing ProductLicense"
gsed -i '/ProductLicense\.framework in /d' XCreds.xcodeproj/project.pbxproj
perl -0pi -e 's{\n\t\t\tprojectReferences = \(.*?\n\t\t\t\);}{}s or die "projectReferences not found"' XCreds.xcodeproj/project.pbxproj
gsed -i '/#import <ProductLicense\/ProductLicense.h>/d' XCreds/XCreds-Bridging-Header.h XCreds/XCredsLoginPlugIn-Bridging-Header.h
grep -rl --include='*.swift' '^import ProductLicense' . | while read -r f; do gsed -i '/^import ProductLicense/d' "$f"; done
# WebViewController.swift is compiled into both targets that use these classes (XCreds, XCredsLoginPlugin)
cat <<'EOF' >> XCreds/WebViewController.swift

// ---- FreeIPA build: stand-ins for the private ProductLicense module ----
enum LicenseState { case valid(Int), invalid, trial(Int), trialExpired, expired }
final class LicenseChecker {
    static func currentLicenseState(bundleID: String) -> LicenseState { return .valid(31536000) }
}
enum LicenseUsageEvent { case checkin }
final class VersionCheck: Sendable {
    static let shared = VersionCheck()
    func reportLicenseUsage(event: LicenseUsageEvent) async {}
    func versionForIdentifier(identifier: String, version: String, completion: (Bool, String) -> Void) async {}
}
EOF

# WebAuthn bridge: lets the Keycloak page use a USB security key from the XCreds web view,
# including at the login window (see WebAuthnBridge.swift in this repo)
echo "adding WebAuthn bridge"
cat "$GITHUB_WORKSPACE/WebAuthnBridge.swift" >> XCreds/WebViewController.swift
gsed -i 's/^\(\s*\)self\.webView\.navigationDelegate = self$/&\n\1XCredsWebAuthnBridge.install(on: self.webView)/' XCreds/WebViewController.swift
[ "$(grep -c 'XCredsWebAuthnBridge.install(on: self.webView)' XCreds/WebViewController.swift)" = 1 ] || { echo "WebAuthn hook point not found"; exit 1; }
# The USB side needs root at the login window: run it as a subcommand of the XCreds binary from a LaunchDaemon
gsed -i 's/ClearDSEntries\.self, RunApp\.self\]/ClearDSEntries.self, WebAuthnHelper.self, RunApp.self]/' XCreds/AppDelegate.swift
grep -q 'WebAuthnHelper.self' XCreds/AppDelegate.swift || { echo "CLI subcommand list not found"; exit 1; }
cat <<'EOF' >> XCreds/AppDelegate.swift

extension xcreds {
    struct WebAuthnHelper: ParsableCommand {
        static var configuration = CommandConfiguration(commandName: "webauthn-helper", abstract: "Run the WebAuthn USB helper (started by launchd as root).")
        func run() throws { XCWAHelperServer.run() }
    }
}
EOF
# Installer: register the helper daemon (inserted before the script's early exits)
cat <<EOF > /tmp/xcwa_postinstall_block.sh
# WebAuthn USB helper (FreeIPA build)
xcwa_plist="\${target_volume}/Library/LaunchDaemons/$BUNDLE_ID_PREFIX.xcreds.webauthn-helper.plist"
cat > "\${xcwa_plist}" <<'XCWAPLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$BUNDLE_ID_PREFIX.xcreds.webauthn-helper</string>
    <key>ProgramArguments</key>
    <array><string>/Applications/XCreds.app/Contents/MacOS/XCreds</string><string>webauthn-helper</string></array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
</dict>
</plist>
XCWAPLIST
chown root:wheel "\${xcwa_plist}" || true
chmod 644 "\${xcwa_plist}" || true
/bin/launchctl bootout system/$BUNDLE_ID_PREFIX.xcreds.webauthn-helper 2>/dev/null || true
/bin/launchctl bootstrap system "\${xcwa_plist}" || true

EOF
gsed -i '/^if \/usr\/bin\/pgrep -q "Setup Assistant"/e cat /tmp/xcwa_postinstall_block.sh' build_resources/Packages/XCreds/scripts/postinstall.sh
grep -q 'webauthn-helper' build_resources/Packages/XCreds/scripts/postinstall.sh || { echo "postinstall hook point not found"; exit 1; }
# Uninstaller: stop and remove the helper daemon
cat <<EOF > /tmp/xcwa_uninstall_block.sh
# WebAuthn USB helper (FreeIPA build)
/bin/launchctl bootout system/$BUNDLE_ID_PREFIX.xcreds.webauthn-helper 2>/dev/null || true
rm -f "\${target_volume}/Library/LaunchDaemons/$BUNDLE_ID_PREFIX.xcreds.webauthn-helper.plist"
rm -f /var/run/xcreds-webauthn.sock

EOF
gsed -i '/^\/usr\/sbin\/pkgutil --forget/e cat /tmp/xcwa_uninstall_block.sh' "build_resources/Packages/XCreds Uninstaller/Scripts/postinstall.sh"
grep -q 'webauthn-helper' "build_resources/Packages/XCreds Uninstaller/Scripts/postinstall.sh" || { echo "uninstaller hook point not found"; exit 1; }

# Optional: let the XCreds app use WebAuthn/passkeys in its web view for one domain.
# Only runs when both WEBAUTHN_DOMAIN and XCREDS_APP_PROFILE secrets are set.
WEBAUTHN_DOMAIN=""
XCREDS_APP_PROFILE_B64=""
if [ -n "$WEBAUTHN_DOMAIN" ] && [ -n "$XCREDS_APP_PROFILE_B64" ]; then
  echo "adding associated-domains entitlement to the XCreds app"
  # xCreds.entitlements is shared with the login plugin, so the app gets its own copy
  cp XCreds/xCreds.entitlements XCreds/xCreds-app.entitlements
  /usr/libexec/PlistBuddy -c "Add :com.apple.developer.associated-domains array" -c "Add :com.apple.developer.associated-domains:0 string webcredentials:$WEBAUTHN_DOMAIN" XCreds/xCreds-app.entitlements
  P="$BUNDLE_ID_PREFIX" perl -0pi -e '$n = s{CODE_SIGN_ENTITLEMENTS = XCreds/xCreds\.entitlements;((?:(?!\n\t\t\};).)*?PRODUCT_BUNDLE_IDENTIFIER = \Q$ENV{P}\E\.xcreds;)}{CODE_SIGN_ENTITLEMENTS = "XCreds/xCreds-app.entitlements";$1}gs; $n == 2 or die "expected 2 XCreds app build configs, patched $n"' XCreds.xcodeproj/project.pbxproj
fi

# Overwrite build.sh
echo "overwriging build.sh"
cat <<EOF > build.sh
#!/bin/bash
set -e
pushd ./build_resources/buildscripts/
SKIP_DMG=1 ./build.sh --force
popd
EOF

# Disable git in build script
echo "disable git in build"
gsed -i 's/^git/#git/' build_resources/buildscripts/build.sh

# Remove debug logging from TokenManager:
gsed -i 's/,[^,]*Debug")//' XCreds/TokenManager.swift

# Overwrite NoMADSession.swift with FreeIPA Version
cp "$GITHUB_WORKSPACE/NoMADSession.swift" NoMADSession.swift


# Fix build commands (local: signed-in Xcode account instead of an API key)
echo "fixing build commands"
gsed -i "s|xcodebuild archive|xcodebuild archive -allowProvisioningUpdates|" build_resources/buildscripts/build.sh
gsed -i 's|xcodebuild -exportArchive .*|xcodebuild -exportArchive -allowProvisioningUpdates -archivePath "${temp_folder}/${PRODUCT_NAME}.xcarchive"  -exportOptionsPlist "${SRC_PATH}/build_resources/exportOptions.plist" -exportPath "${BUILD_FOLDER}"|' build_resources/buildscripts/build.sh

# Find the Developer ID provisioning profiles already installed on this Mac
profile_uuid() {
  local appid="$1" f
  for f in "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"/* "$HOME/Library/MobileDevice/Provisioning Profiles"/*; do
    [ -f "$f" ] || continue
    security cms -D -i "$f" 2>/dev/null | /usr/bin/python3 -I -c '
import sys,plistlib
d=plistlib.loads(sys.stdin.buffer.read()); e=d.get("Entitlements",{})
ok=d.get("ProvisionsAllDevices") and (e.get("com.apple.application-identifier") or "")==sys.argv[1]
print(d["UUID"]) if ok else None
sys.exit(0 if ok else 1)' "$appid" && return 0
  done
  echo "no Developer ID profile found for $appid" >&2; return 1
}
autofill_uuid=$(profile_uuid "$id.$BUNDLE_ID_PREFIX.xcreds.XCreds-AutoFill")
extension_uuid=$(profile_uuid "$id.$BUNDLE_ID_PREFIX.xcreds.XCreds-AutoFill.XCreds-AutoFill-Extension")
echo "profiles: autofill=$autofill_uuid extension=$extension_uuid"
app_profile_entry=""


# Overwrite exportOptions.plist
echo "Overwriting exportOptions.plist"
cat <<EOF > build_resources/exportOptions.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>developer-id</string>
    <key>signingStyle</key>
    <string>manual</string>
    <key>provisioningProfiles</key>
    <dict>
        <key>$BUNDLE_ID_PREFIX.xcreds.XCreds-AutoFill</key>
        <string>$autofill_uuid</string>
        <key>$BUNDLE_ID_PREFIX.xcreds.XCreds-AutoFill.XCreds-AutoFill-Extension</key>
        <string>$extension_uuid</string>
        $app_profile_entry
    </dict>
</dict>
</plist>
EOF

# Local only: let Xcode create/fetch Developer ID profiles for the certificate on this Mac at export time
# (the CI profiles are tied to the CI certificate). Needs a working sign-in under Xcode > Settings > Accounts.
cat > build_resources/exportOptions.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>developer-id</string>
    <key>signingStyle</key><string>automatic</string>
    <key>teamID</key><string>$id</string>
</dict>
</plist>
EOF

# Build
echo "starting build"
BUILD_LOG=$(mktemp)
./build.sh | tee "$BUILD_LOG"
build_dir=$(tail -n 5 "$BUILD_LOG" | tail -r | grep -m1 'output is in' | sed 's/^output is in //')

# Fix packages
echo "fixing packages"
cd "$build_dir"
find . -iname "*.pkgproj" -type f | while read -r proj; do /usr/libexec/PlistBuddy -c "Delete :PROJECT:PROJECT_SETTINGS:CERTIFICATE" "$proj" 2>/dev/null || true; done
gsed -i '/REFERENCE_FOLDER_PATH/d' Packages/XCreds/XCreds_template.pkgproj
gsed -i '/\/tmp/d' Packages/XCreds/XCreds_template.pkgproj
cp -a XCreds.app Packages/XCreds

# Build packages
echo "starting package build"
find . -iname "XCreds*.pkgproj*" | sed -e 's_\(.*\)_"\1"_g' | xargs -L1 packagesbuild -v
echo "starting package sign"
mkdir -p $OUT
find . -iname "*.pkg" -type f | while read -r pkg; do /usr/bin/productsign --sign "Developer ID Installer: $id_full" "$pkg" "${pkg}_signed" 2>/dev/null || true; mv "${pkg}_signed" "$pkg"; mv "$pkg" "$OUT/"; done


echo
echo "DONE. Packages (signed, not notarized) are in: $OUT"
ls -la "$OUT"
