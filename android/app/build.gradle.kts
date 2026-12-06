plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.skywalker.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.skywalker.vpn"
        minSdk = 24
        targetSdk = 34
        versionCode = 6
        versionName = "0.6.0"

        // Where the app asks for its own WireGuard profile (backend/server.py).
        // Override without editing:  ./gradlew assembleDebug -Pskywalker.backend=http://IP:8080
        val backendUrl = (project.findProperty("skywalker.backend") as String?)
            ?: "http://192.168.1.137:8080"
        buildConfigField("String", "BACKEND_URL", "\"$backendUrl\"")

        // Shared secret for the provisioning backend. Set it at build time:
        //   ./gradlew assembleDebug -Pskywalker.token=<token from backend/api_token.txt>
        val backendToken = (project.findProperty("skywalker.token") as String?) ?: ""
        buildConfigField("String", "BACKEND_TOKEN", "\"$backendToken\"")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    testOptions {
        // android.util.Log etc. return defaults in JVM unit tests instead of throwing
        unitTests.isReturnDefaultValues = true
    }
    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
}

dependencies {
    implementation(libs.core.ktx)
    implementation(libs.appcompat)
    implementation(libs.material)
    implementation(libs.constraintlayout)
    implementation(libs.lifecycle.runtime.ktx)
    // Official WireGuard embeddable tunnel (bundles wireguard-go native libs)
    implementation(libs.wireguard.tunnel)
    // Go engine (stealth transport): build it with android/golib/build.sh
    implementation(files("libs/skywalker-go.aar"))
    // QR codes for shared-device configs and the Sky Walker Wi-Fi
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
    // Real org.json for JVM tests (android.jar only has stubs)
    testImplementation(libs.org.json)
}
