resource "aws_security_group" "admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "web" {
  iam_instance_profile        = aws_iam_instance_profile.app.name
  associate_public_ip_address = true
  metadata_options { http_tokens = "optional" }
  user_data = <<EOT
export DB_PASSWORD=Sup3rS3cretValue
EOT
}
resource "aws_iam_policy" "deploy" {
  policy = jsonencode({ Statement = [{ Effect = "Allow",
    Action = ["iam:PassRole", "ec2:RunInstances"], Resource = "*" }] })
}
resource "aws_snapshot_create_volume_permission" "share" { account_id = "all" }
resource "aws_ebs_volume" "data" { encrypted = false }
resource "openstack_networking_port_v2" "vip" {
  allowed_address_pairs { ip_address = "0.0.0.0/0" }
}
