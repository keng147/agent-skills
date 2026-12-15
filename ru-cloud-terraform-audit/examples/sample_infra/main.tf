# Synthetic Yandex Cloud and Cloud.ru Terraform configuration with deliberate audit issues

terraform {
  required_providers {
    yandex = {
      source  = "yandex-cloud/yandex"
      version = ">= 0.100"
    }
    sbercloud = {
      source = "sbercloud-terraform/sbercloud"
    }
  }
}

provider "yandex" {
  cloud_id  = "b1g00000000000000001"
  folder_id = "b1g00000000000000002"
  zone      = "ru-central1-a"
  token     = "y0_AgAAAAB_SYNTHETIC_FAKE_TOKEN_DEMO_1234567890"
}

resource "yandex_storage_bucket" "public_assets" {
  bucket = "company-public-backup-demo"
  acl    = "public-read-write"
}

resource "yandex_mdb_postgresql_cluster" "prod_pg" {
  name        = "prod-pg-main"
  environment = "PRODUCTION"
  network_id  = "enp00000000000000001"

  host {
    zone             = "ru-central1-a"
    subnet_id        = "e9b00000000000000001"
    assign_public_ip = true
  }
}

resource "yandex_kubernetes_cluster" "prod_k8s" {
  name       = "prod-k8s-main"
  network_id = "enp00000000000000001"

  master {
    public_ip = true
  }

  labels = {
    env   = "prod"
    owner = "platform"
  }
}

resource "yandex_compute_instance" "prod_app" {
  name        = "prod-app-01"
  platform_id = "standard-v3"

  resources {
    cores  = 4
    memory = 8
  }

  scheduling_policy {
    preemptible = true
  }

  network_interface {
    subnet_id = "e9b00000000000000001"
    nat       = true
  }
}
