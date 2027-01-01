plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "io.github.mrlundaa.lanscan"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.mrlundaa.lanscan"
        minSdk = 26
        targetSdk = 36
        versionCode = 20010
        versionName = "2.0.10"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("foss") {
            dimension = "distribution"
            buildConfigField("boolean", "ALLOW_EXTERNAL_DONATION", "true")
            buildConfigField("boolean", "ALLOW_SELF_UPDATE", "true")
            buildConfigField("String", "FLAVOR_LABEL", "\"FOSS (GitHub / F-Droid)\"")
        }
        create("play") {
            dimension = "distribution"
            buildConfigField("boolean", "ALLOW_EXTERNAL_DONATION", "false")
            buildConfigField("boolean", "ALLOW_SELF_UPDATE", "false")
            buildConfigField("String", "FLAVOR_LABEL", "\"Google Play\"")
        }
    }

    signingConfigs {
        create("release") {
            val ksPath = System.getenv("ANDROID_KEYSTORE_PATH")
            if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
                storeFile = file(ksPath)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val relSign = signingConfigs.findByName("release")
            signingConfig = relSign?.takeIf { it.storeFile != null }
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.02.00")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.10.0")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.google.android.material:material:1.12.0")

    testImplementation("junit:junit:4.13.2")
    debugImplementation("androidx.compose.ui:ui-tooling")
}

tasks.configureEach {
    if (name.startsWith("sign") && name.endsWith("ReleaseBundle")) {
        doFirst {
            if (android.signingConfigs.getByName("release").storeFile == null) {
                throw GradleException("Release bundles require ANDROID_KEYSTORE_PATH and release signing credentials.")
            }
        }
    }
}
