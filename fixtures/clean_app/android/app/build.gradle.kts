android {
    namespace = "in.tidy.app"
    defaultConfig {
        applicationId = "in.tidy.app"
        targetSdk = 36
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
        }
    }
}
