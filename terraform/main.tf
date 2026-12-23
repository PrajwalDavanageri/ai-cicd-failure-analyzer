provider "aws" {
  region = "ap-south-1"
}

resource "aws_instance" "demo" {
  ami           = "ami-0123456789abcdef0"
  instance_typee = "t3.micro"

  tags = {
    Name = "terraform-failure-analyzer-demo"
  }
}