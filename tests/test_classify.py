import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg
from classify_v2 import classify_package, host_denied, host_ok, load_catalog, validate_catalog


def main():
    catalog = load_catalog()
    catalog = [
        {
            "prefix": "com.foo.",
            "sdk_name": "Foo",
            "category": "uncertain",
            "source": "test",
            "match_type": "prefix",
        }
    ] + catalog

    def cat(pkg, app=""):
        return classify_package(pkg, app, catalog, cfg)

    r = cat("kotlin")
    assert r[0] == "toolchain", r
    r = cat("kotlin.collections")
    assert r[0] == "toolchain", r
    r = cat("com.google.android.material")
    assert r[0] == "toolchain", r
    r = cat("com.foobar")
    assert r[0] != "sdk" or r[1] != "Foo", r
    assert not ("com.foobar" + ".").startswith("com.foo.")
    r = cat("com.facebook.react.bridge")
    assert r[0] == "framework" and r[3] == "react_native", r
    r = cat("com.unity3d.player")
    assert r[0] == "framework" and r[3] == "unity", r
    r = cat("com.unity3d.ads")
    assert r[0] == "sdk", r
    assert r[0] != "framework", r

    ok, ip = host_ok("www.")
    assert ok is False, (ok, ip)
    ok, ip = host_ok("example.com")
    assert ok is False, (ok, ip)
    ok, ip = host_ok("foo.example.com")
    assert ok is False, (ok, ip)
    ok, ip = host_ok("schemas.microsoft.com")
    assert ok is False, (ok, ip)
    ok, ip = host_ok("github.com")
    assert ok is True and ip is False, (ok, ip)
    ok, ip = host_ok("8.8.8.8")
    assert ok is True and ip is True, (ok, ip)
    assert host_denied("page.example.org") is True

    r = cat("com.facebook")
    assert r[0] == "sdk" and r[1] == "Facebook SDK", r
    r = cat("com.facebook.login.widget")
    assert r[0] == "sdk" and r[1] == "Facebook SDK", r
    r = cat("com.facebook.soloader")
    assert r[0] == "sdk" and r[1] == "Meta OSS libraries", r
    r = cat("com.facebook.fbreact.specs")
    assert r[0] == "framework" and r[3] == "react_native", r
    r = cat("com.google.errorprone.annotations")
    assert r[0] == "toolchain", r
    r = cat("bitter.jnibridge")
    assert r[0] == "framework" and r[3] == "unity", r
    r = cat("org.fmod")
    assert r[0] == "framework" and r[3] == "unity", r

    r = cat("com.facebook.katana.feed", "com.facebook.katana")
    assert r[0] == "first_party" and r[4] == "exact", r
    r = cat("com.facebook.login", "com.facebook.katana")
    assert r[0] == "sdk" and r[1] == "Facebook SDK", r
    r = cat("com.google.android.gms.internal.ads", "com.example.app")
    assert r[0] == "sdk" and r[1] == "Google Mobile Ads" and r[2] == "ads", r
    r = cat("com.google.android.gms.internal.mlkit_vision_digital_ink")
    assert r[0] == "sdk" and r[1] == "ML Kit", r
    r = cat("com.google.android.gms.foo")
    assert r[0] == "sdk" and r[1] == "Google Play Services (other)", r
    r = cat("com.google.android.a")
    assert r[0] == "sdk" and r[1] == "Google (unresolved)", r
    r = cat("com.facebook.k.n")
    assert r[0] == "sdk" and r[1] == "Meta (unresolved)", r
    r = cat("com.facebook.imagepipeline.core")
    assert r[0] == "sdk" and r[1] == "Fresco", r
    r = cat("com.facebook.debug.holder")
    assert r[0] == "framework" and r[3] == "react_native", r
    r = cat("_COROUTINE")
    assert r[0] == "toolchain", r
    r = cat("com.squareup.picasso")
    assert r[0] == "sdk" and r[1] == "Picasso", r
    r = cat("org.junit.runner")
    assert r[0] == "toolchain", r
    r = cat("j$.time")
    assert r[0] == "toolchain", r
    r = cat("com.xamarin.forms.platform.android")
    assert r[0] == "framework" and r[3] == "xamarin_maui", r
    r = cat("org.cocos2dx.lib")
    assert r[0] == "framework" and r[3] == "cocos2dx", r
    r = cat("com.google.android.gms.identity.intents.model")
    assert r[0] == "sdk" and r[1] == "Google Pay", r
    r = cat("com.google.android.gms.identity")
    assert r[0] == "sdk" and r[1] == "Google Play Services Auth", r
    r = cat("com.google.android.gms.tagmanager_legacy")
    assert r[0] == "sdk" and r[1] == "Google Tag Manager", r
    r = cat("com.bytedance.sdk.component.g")
    assert r[0] == "sdk" and r[1] == "Pangle", r
    r = cat("com.bytedance")
    assert r[0] == "sdk" and r[1] == "ByteDance (unresolved)", r
    r = cat("com.amazon.device.ads")
    assert r[0] == "sdk" and r[1] == "Amazon Publisher Services", r
    r = cat("expo.modules.core")
    assert r[0] == "sdk" and r[1] == "Expo modules", r
    r = cat("com.microsoft.appcenter.crashes")
    assert r[0] == "sdk" and r[1] == "App Center Crashes" and r[2] == "crash_reporting", r
    r = cat("com.google.android.a")
    assert r[0] == "sdk" and r[1] == "Google (unresolved)", r
    r = cat("net.sqlcipher.database")
    assert r[0] == "sdk" and r[1] == "SQLCipher", r
    r = cat("com.unity3d.mediation.banner")
    assert r[0] == "sdk" and r[1] == "Unity LevelPlay Mediation", r
    r = cat("com.amazon.a.a.b")
    assert r[0] == "sdk" and r[1] == "Amazon (unresolved)", r
    validate_catalog()

    print("test_classify.py: all asserts passed")


if __name__ == "__main__":
    main()
