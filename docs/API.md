# REST API

Chạy bằng `keynonce-guard serve`. Khi có `KNG_API_TOKEN`, mọi đường trừ `/health` cần
`Authorization: Bearer <token>`.

| Phương thức, đường | Việc |
|---|---|
| `GET /health` | Trạng thái và phiên bản |
| `POST /api/v1/scans` | Nộp nhiều tệp ở trường `files` (multipart); trả kết quả đầy đủ |
| `GET /api/v1/scans/{bundle_id}` | Đọc lại, kèm quyết định duyệt mới nhất |
| `POST /api/v1/findings/{finding_id}/explain` | Giải thích (LLM nếu được bật) |
| `POST /review/{finding_id}` | Form: `decision`, `reviewer`, `reason`, `expires_at`, `back` |

```bash
curl -F "files=@phien.pcapng" -F "files=@sslkeylog.txt" http://127.0.0.1:8000/api/v1/scans
```

Các trường chính của kết quả: `bundle_id`, `routing`, `observed`, `rules[].signs[].verdict`
(`found`, `not_seen`, `partly`, `blind`) cùng `provide`, `findings[]`, `next_inputs[]`, `gate`,
`integrity`, `limitations`.

Yêu cầu `POST` có `Origin` khác máy chủ bị từ chối.
