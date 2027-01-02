resource "aws_security_group" "admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
resource "aws_instance" "web" {
  iam_instance_profile        = aws_iam_instance_profile.app.name
  associate_public_ip_address = true
  metadata_options { http_tokens = "required" }
  user_data = <<EOT
export DB_PASSWORD=$(vault kv get -field=pw db)
EOT
}
resource "aws_iam_policy" "deploy" {
  policy = jsonencode({ Statement = [{ Effect = "Allow",
    Action = ["iam:PassRole", "ec2:RunInstances"], Resource = "arn:aws:iam::111122223333:role/app" }] })
}
resource "aws_snapshot_create_volume_permission" "share" { account_id = "111122223333" }
resource "aws_ebs_volume" "data" { encrypted = var.encrypt }
resource "openstack_networking_port_v2" "vip" {
  allowed_address_pairs { ip_address = "10.0.0.0/8" }
}
