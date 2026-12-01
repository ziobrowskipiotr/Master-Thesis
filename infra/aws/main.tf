# Konfiguracja Terraform dla AWS (procesor Graviton4 ARM64)
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.0"
    }
  }
}

provider "aws" {
  region = var.region
}

# Szukamy najnowszego oficjalnego obrazu Ubuntu 24.04 LTS dla architektury ARM64
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-arm64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  filter {
    name   = "architecture"
    values = ["arm64"]
  }
}

# Własna sieć VPC, podsieć i wyjście na świat (Internet Gateway)
resource "aws_vpc" "vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name    = "vpc-thesis-arm64"
    Project = "master-thesis"
  }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.vpc.id

  tags = {
    Name = "igw-thesis-arm64"
  }
}

resource "aws_subnet" "subnet" {
  vpc_id                  = aws_vpc.vpc.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true

  tags = {
    Name = "snet-thesis-arm64"
  }
}

resource "aws_route_table" "rt" {
  vpc_id = aws_vpc.vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name = "rt-thesis-arm64"
  }
}

resource "aws_route_table_association" "rta" {
  subnet_id      = aws_subnet.subnet.id
  route_table_id = aws_route_table.rt.id
}

# Prosty firewall wpuszczający połączenia SSH (port 22)
resource "aws_security_group" "sg" {
  name        = "thesis-allow-ssh"
  description = "Dostep SSH do maszyny pomiarowej ARM64"
  vpc_id      = aws_vpc.vpc.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "sg-thesis-arm64"
  }
}

# Automatycznie generujemy lokalny klucz SSH, żeby nie trzeba było go przeklikiwać w konsoli AWS
resource "tls_private_key" "ssh_key" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "local_file" "private_key" {
  content         = tls_private_key.ssh_key.private_key_pem
  filename        = "${path.module}/id_aws_rsa"
  file_permission = "0600"
}

resource "aws_key_pair" "key" {
  key_name   = "kp-thesis-arm64"
  public_key = tls_private_key.ssh_key.public_key_openssh
}

# Maszyna wirtualna EC2 z procesorem AWS Graviton4 (Neoverse-V2)
resource "aws_instance" "vm" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.subnet.id
  vpc_security_group_ids      = [aws_security_group.sg.id]
  key_name                    = aws_key_pair.key.key_name
  associate_public_ip_address = true

  user_data = file("${path.module}/cloud-init.yaml")

  root_block_device {
    volume_size           = var.boot_disk_size_gb
    volume_type           = "gp3"
    delete_on_termination = true
  }

  tags = {
    Name         = "vm-thesis-graviton4"
    Project      = "master-thesis"
    Architecture = "ARM64-Graviton4"
  }
}
