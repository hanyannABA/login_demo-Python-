# 登录注册系统

这是一个基于 Flask 的手机号登录注册系统，包含前端登录/注册界面、后端注册登录逻辑、密码哈希存储、OTP 验证码校验、HTTPS 安全配置和单元测试覆盖率报告。

## 功能特性

- 手机号登录
- 手机号注册
- OTP 验证码校验
- 密码哈希存储，不保存明文密码
- SQLite 用户数据存储
- Session 登录态管理
- HTTPS 强制跳转配置
- Secure / HttpOnly / SameSite Cookie 配置
- 安全响应头配置
- `unittest` 单元测试
- `pytest-cov` HTML 覆盖率报告

## 项目结构

```text
login_demo/
  app.py                    Flask 主程序
  security_utils.py          核心安全工具模块
  test_security_utils.py     单元测试文件
  requirements.txt           Python 依赖
  HTTPS_DEPLOY.md            HTTPS 部署说明
  项目报告.docx              项目报告
  users.db                   SQLite 数据库
  templates/
    login.html               登录/注册主界面
    register.html            注册入口跳转页
    index.html               登录成功页
  static/
    images/
      logo.png               页面图标，可自行替换
  htmlcov/
    index.html               覆盖率 HTML 报告入口
```

## 环境准备

建议使用 Python 3.10 及以上版本。

安装依赖：

```bash
cd login_demo
python -m pip install -r requirements.txt
```

## 启动项目

开发环境运行：

```bash
cd login_demo
python app.py
```

浏览器访问：

```text
http://127.0.0.1:5000/login
```

## 使用说明

1. 打开登录页面。
2. 切换到注册界面。
3. 输入手机号，点击“获取验证码”。
4. 当前演示环境会直接在页面显示验证码。
5. 输入验证码和密码完成注册。
6. 返回登录界面，使用手机号和密码登录。
7. 登录成功后进入 `/index` 页面。

注意：当前验证码逻辑用于课程演示。正式上线时，应接入真实短信服务，不要把验证码返回给前端。

## 安全模块说明

核心安全逻辑位于 `security_utils.py`。

密码哈希：

```python
hash_password(password)
verify_password(password_hash, password)
```

OTP 验证：

```python
generate_otp()
verify_otp(expected_code, submitted_code, expected_phone, submitted_phone)
```

对称加密演示：

```python
encrypt_message(plaintext, secret)
decrypt_message(token, secret)
```

说明：项目公网传输安全依赖 HTTPS/TLS。TLS 本身使用公钥协商会话密钥，再用对称密钥加密通信内容。`security_utils.py` 中的对称加密函数主要用于课程测试和安全模块覆盖。

## HTTPS 配置

生产环境建议使用 Nginx、Caddy 或 Apache 作为反向代理，在代理层配置 TLS 证书，再转发到 Flask/Gunicorn。

推荐环境变量：

```bash
SECRET_KEY=请替换为强随机字符串
FORCE_HTTPS=true
SESSION_COOKIE_SECURE=true
TRUST_PROXY=true
```

本地 HTTPS 测试可设置证书路径：

```bash
SSL_CERT_FILE=cert.pem
SSL_KEY_FILE=key.pem
python app.py
```

更多说明见：

```text
HTTPS_DEPLOY.md
```

## 单元测试

运行 `unittest`：

```bash
cd login_demo
python -m unittest test_security_utils.py -v
```

运行 `pytest-cov` 并生成 HTML 覆盖率报告：

```bash
cd login_demo
python -m pytest test_security_utils.py --cov=security_utils --cov-report=term-missing --cov-report=html
```

当前测试结果：

```text
collected 1020 items
1020 passed
security_utils.py 100%
```

覆盖率报告入口：

```text
htmlcov/index.html
```

## 项目报告

已生成 Word 项目报告：

```text
项目报告.docx
```

报告包含：

- 系统架构图
- 登录注册工作流程图
- 核心代码片段解析
- 单元测试覆盖率报告截图

如需重新生成报告：

```bash
cd login_demo
python generate_project_report.py
```

## 部署注意事项

- 不要在生产环境使用 Flask 内置开发服务器。
- 生产环境建议使用 Gunicorn/uWSGI + Nginx/Caddy。
- 必须设置强随机 `SECRET_KEY`。
- 必须使用 HTTPS。
- 正式上线前应接入真实短信验证码服务。
- `users.db` 是 SQLite 数据库，适合课程演示和小规模部署；生产环境可替换为 MySQL/PostgreSQL。
- 不要将测试账号、真实手机号、证书私钥提交到公开仓库。

## 运行示例

```bash
cd login_demo
python -m pip install -r requirements.txt
python app.py
```

访问：

```text
http://127.0.0.1:5000/login
```
