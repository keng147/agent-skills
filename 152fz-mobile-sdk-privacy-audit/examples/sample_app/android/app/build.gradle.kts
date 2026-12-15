plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ru.example.shopapp"
    compileSdk = 34
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("com.google.firebase:firebase-analytics:22.0.2")
    implementation("com.google.firebase:firebase-crashlytics:19.0.3")
    implementation("com.google.firebase:firebase-messaging:24.0.0")
    implementation("com.android.billingclient:billing:7.0.0")
    implementation("com.appsflyer:af-android-sdk:6.14.2")
}
