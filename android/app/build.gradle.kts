plugins {
    id("com.android.application")
}

android {
    namespace = "app.meshway.client"
    compileSdk = 36

    defaultConfig {
        applicationId = "app.meshway.client"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }
}

dependencies {
    implementation("com.wireguard.android:tunnel:1.0.20250531")
}
