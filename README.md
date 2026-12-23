# secscan-headers

A zero-dependency **Cybersecurity** CLI auditing HTTP response security headers (**HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy**), wildcard CORS, server version banners, and cookie flags (`HttpOnly`, `Secure`, `SameSite`).

## Run & Test

```bash
python -m unittest discover -s tests -v
python src/secscan.py https://example.com
```

## License

MIT License — see [LICENSE](LICENSE).
