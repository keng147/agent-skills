# Synthetic Security Groups and OBS bucket for Yandex Cloud and Cloud.ru (SberCloud)

resource "yandex_vpc_security_group" "open_admin_sg" {
  name       = "open-admin-sg"
  network_id = "enp00000000000000001"

  ingress {
    protocol       = "TCP"
    port           = 22
    v4_cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    protocol       = "TCP"
    port           = 5432
    v4_cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    protocol       = "ANY"
    port           = -1
    v4_cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "sbercloud_networking_secgroup_rule" "open_clickhouse" {
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 8123
  port_range_max    = 9000
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = "sg-demo-0001"
}

resource "sbercloud_obs_bucket" "public_obs_dump" {
  bucket = "cloudru-public-dump-demo"
  acl    = "public-read"
}
