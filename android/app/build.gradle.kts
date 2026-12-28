plugins {
    id("com.android.application")
}

// Версия приложения: versionCode — номер сборки CI (ZENTRIX_VERSION_CODE),
// локально — 1. Подпись: отладочный ключ из репозитория (zentrix-debug.jks).
// Пароль ключа не секрет — так решил владелец репозитория; см. android/README.md.
val vc = (System.getenv("ZENTRIX_VERSION_CODE") ?: "1").toInt()

android {
    namespace = "by.csl.zentrix"
    compileSdk = 35

    defaultConfig {
        applicationId = "by.csl.zentrix"
        minSdk = 26
        targetSdk = 35
        versionCode = vc
        versionName = "1.0.$vc"
    }

    signingConfigs {
        create("zentrix") {
            storeFile = rootProject.file("zentrix-debug.jks")
            storePassword = "zentrix-debug"
            keyAlias = "zentrix"
            keyPassword = "zentrix-debug"
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("zentrix")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true // BuildConfig.VERSION_NAME — в User-Agent и в настройках
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

// Зависимостей нет: туннелем управляет официальное приложение WireGuard
// (com.wireguard.android), панель открывается в системном WebView.
