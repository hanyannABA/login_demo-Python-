# HTTPS 部署说明

HTTPS/TLS 通讯本身就是混合加密流程：浏览器通过服务器证书中的公钥协商会话密钥，之后使用对称密钥加密 HTTP 请求和响应。因此登录、注册、验证码、Cookie 都应走 HTTPS。

## 生产环境推荐

推荐使用 Nginx/Caddy/Apache 作为反向代理，在代理层配置 TLS 证书，然后把请求转发给 Flask/Gunicorn。

Flask 运行环境变量：

```bash
SECRET_KEY=请替换为强随机字符串
FORCE_HTTPS=true
SESSION_COOKIE_SECURE=true
TRUST_PROXY=true
```

Gunicorn 示例：

```bash
pip install -r requirements.txt gunicorn
gunicorn -w 4 -b 127.0.0.1:8000 app:app
```

Nginx 只需要监听 `443 ssl`，配置证书，并转发到 `127.0.0.1:8000`。`TRUST_PROXY=true` 会让 Flask 正确认识代理传来的 HTTPS 协议头。

## 本地 HTTPS 测试

如果你有证书文件，可直接设置：

```bash
SSL_CERT_FILE=cert.pem
SSL_KEY_FILE=key.pem
python app.py
```

此时 Flask 开发服务会以 HTTPS 启动。生产环境不要直接使用 Flask 内置开发服务器。

## 当前安全配置

`app.py` 已加入：

- HTTP 强制跳转 HTTPS：`FORCE_HTTPS=true`
- Secure Cookie：`SESSION_COOKIE_SECURE=true`
- HttpOnly Cookie
- SameSite=Lax
- HSTS 响应头
- X-Frame-Options
- X-Content-Type-Options
- Referrer-Policy

验证码目前仍是演示逻辑，会返回到页面提示。正式上线前需要接入短信服务商，并且不要把验证码返回给前端。
