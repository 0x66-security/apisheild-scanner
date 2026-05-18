# APIShield Scanner

> ⚠️ **Disclaimer**: This tool is for authorized security testing only. Illegal use is strictly prohibited.

<div align="center">

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)
![Version](https://img.shields.io/badge/Version-1.1.0-orange.svg)

**A Powerful API Security Testing Tool for Blackbox Penetration Testing**

Developed and maintained by [0x66安全 Team](https://mp.weixin.qq.com)

[Features](#-features) • [Quick Start](#-quick-start) • [Documentation](#-documentation) • [Contributing](#-contributing)

</div>

---

## 📖 Project Overview

APIShield Scanner is a comprehensive API security testing tool designed for security researchers and penetration testers. It provides both Graphical User Interface (GUI) and Command Line Interface (CLI) modes, supporting automated path discovery, authorization comparison, CORS configuration detection, and sensitive information identification.

### 🎯 Use Cases

- 🔍 **API Security Auditing**: Automatically discover unauthorized API endpoints
- 🛡️ **Authorization Validation**: Test the effectiveness of authentication and authorization mechanisms
- 🌐 **CORS Configuration Check**: Identify Cross-Origin Resource Sharing configuration issues
- 🔐 **Sensitive Data Leak Detection**: Automatically identify sensitive data in responses
- 📊 **Security Report Generation**: Generate detailed HTML/JSON/CSV test reports

---

## ✨ Features

### Core Features

#### 1. Automated Path Scanning
- ✅ Built-in common API path dictionary
- ✅ Support for custom path dictionary import
- ✅ Multi-target batch scanning
- ✅ Intelligent progress management and result display

#### 2. Authorization Comparison Testing
- ✅ Automatic detection of interfaces requiring authentication
- ✅ Simulate unauthenticated access testing
- ✅ Identify unauthorized access vulnerabilities
- ✅ Support multiple authentication methods (Bearer Token, Cookie, etc.)

#### 3. CORS Security Detection
- ✅ Standard OPTIONS preflight request
- ✅ Access-Control-Allow-Origin reflection detection
- ✅ Credential carrying risk assessment
- ✅ Multi-level risk classification (Critical/High/Medium/Low)

#### 4. Manual Request Testing
- ✅ Full HTTP method support (GET, POST, PUT, DELETE, etc.)
- ✅ Query parameter independent editing and URL encoding
- ✅ Custom Headers configuration
- ✅ Request Body editing (supports JSON, forms, etc.)
- ✅ Environment variable support (`{{variable_name}}`)
- ✅ Request history and favorites
- ✅ cURL command export

#### 5. Sensitive Information Detection
- ✅ API Keys and Tokens identification
- ✅ Database connection string detection
- ✅ Private key and certificate file recognition
- ✅ Personal information (email, phone, ID card) detection
- ✅ Extended detection range to first 20000 characters

#### 6. Multi-format Report Output
- ✅ JSON format detailed report
- ✅ CSV format tabular data
- ✅ HTML format visual report
- ✅ Risk classification and statistical summary

---

## 🚀 Quick Start

### Requirements

- Python 3.8 or higher
- Supported OS: Windows, Linux, macOS

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/0x66-security/apisheild-scanner.git
cd apisheild-scanner
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Run the tool**

**Start GUI mode (Recommended)**:
```bash
python apishield_scanner.py --gui
```

**Start CLI mode**:
```bash
python apishield_scanner.py --cli -u https://api.example.com
```

### Basic Usage

#### GUI Mode

1. **Global Configuration**
   - Enter **Single Base URL** for manual testing and CORS testing
   - Enter **Batch Targets** for automatic scanning
   - Configure authentication (Authorization/Cookie)
   - Set thread count and request delay
   - Choose whether to allow dangerous methods

2. **Automatic Scanning**
   - Click "Start Automatic Scan"
   - View scan progress and results in real-time
   - Support stopping midway

3. **Manual Testing**
   - Switch to "Manual Test" tab
   - Enter URL, select method, configure parameters
   - Send request and view response

### CLI Mode Usage

#### Quick Start

```bash
# Show help information
python apishield_scanner.py

# GUI mode
python apishield_scanner.py --gui

# CLI automatic scanning
python apishield_scanner.py --cli -u https://api.example.com
```

```bash
# Basic scanning
python apishield_scanner.py --cli -u https://api.example.com

# Specify methods and path file
python apishield_scanner.py --cli \
  -u https://api.example.com \
  -m GET,POST \
  -w paths.txt \
  -t 20 \
  -d 0.05

# Enable authorization comparison
python apishield_scanner.py --cli \
  -u https://api.example.com \
  --auth-compare \
  --auth-compare-limit 100
```

---

## 📚 Documentation

### Command Line Arguments

| Parameter | Short | Description | Default |
|-----------|-------|-------------|---------|
| `--cli` | `-c` | Start CLI mode | - |
| `--gui` | `-g` | Start GUI mode | - |
| `--targets` | `-u` | Target URL, supports comma-separated multiple targets | Required |
| `--base-url` | - | Single target URL, compatible with older usage | - |
| `--methods` | `-m` | HTTP methods, comma-separated | GET |
| `--paths-file` | `-w` | Custom path dictionary file | Built-in dictionary |
| `--processes` | `-p` | Parallel process count | 1 |
| `--threads` | `-t` | Concurrent threads per process | 20 |
| `--delay` | `-d` | Request delay in seconds | 0 |
| `--timeout` | `-T` | Request timeout in seconds | 5 |
| `--retries` | `-r` | Retry count on network errors | 1 |
| `--limit` | `-l` | Maximum number of paths to use (0 = unlimited) | 0 |
| `--output-dir` | `-o` | Output directory | api_test_output |
| `--auth-header` | `-H` | Authorization header | - |
| `--cookie` | `-C` | Cookie header | - |
| `--proxy` | `-x` | Proxy address | - |
| `--no-verify-tls` | - | Disable TLS certificate verification | False |
| `--allow-out-of-scope` | - | Allow requests outside the base host | False |
| `--allow-destructive-methods` | - | Allow POST/PUT/PATCH/DELETE and other non-readonly methods | False |
| `--auth-compare` | - | Enable authorization comparison | True |
| `--no-auth-compare` | - | Disable authorization comparison | False |
| `--auth-compare-limit` | - | Authorization comparison limit | 100 |
| `--dict-size` | `-D` | Built-in dictionary size | 1000 |
| `--success-codes` | `-s` | Status codes treated as interesting | 200,201,202,204,301,302,307,308,401,403,405 |
| `--scheme-mode` | - | Auto-completion scheme mode: both/http/https | both |
| `--show-all` | - | Show all results in CLI output | False |
| `--yes` | `-y` | Skip confirmation prompt | False |

### Environment Variables Usage

In manual mode, you can use `{{variable_name}}` to reference environment variables:

```
Headers:
Authorization: Bearer {{token}}
X-User-ID: {{user_id}}

Query Parameters:
page={{page_num}}
limit={{page_size}}
```

Set variable values in the "🌍 Environment Variables" dialog.

### Target File Format

Supports TXT file import for target list, one target per line or comma-separated:

**Format 1: One per line**
```
https://api.example.com
https://test.example.com
http://dev.example.com:8080
```

**Format 2: Comma-separated**
```
https://api.example.com, https://test.example.com, http://dev.example.com:8080
```

**Format 3: Mixed usage**
```
https://api.example.com, https://test.example.com
http://dev.example.com:8080
https://staging.example.com
```

---

## 🔧 Technical Architecture

### Core Technology Stack

- **GUI Framework**: Tkinter
- **HTTP Client**: Requests
- **Concurrency**: ThreadPoolExecutor + ProcessPoolExecutor
- **Data Processing**: JSON, CSV
- **Report Generation**: HTML templates

### Architecture Design

```
┌─────────────────────────────────────┐
│         User Interface              │
│  ┌──────────┐  ┌─────────────────┐ │
│  │   GUI    │  │      CLI        │ │
│  └──────────┘  └─────────────────┘ │
└─────────────────────────────────────┘
                ↓
┌─────────────────────────────────────┐
│       Core Engine                   │
│  ┌──────────────────────────────┐  │
│  │  Path Discovery              │  │
│  │  Auth Comparison             │  │
│  │  CORS Testing                │  │
│  │  Sensitive Data Detection    │  │
│  └──────────────────────────────┘  │
└─────────────────────────────────────┘
                ↓
┌─────────────────────────────────────┐
│       Output Layer                  │
│  ┌────────┐ ┌──────┐ ┌──────────┐ │
│  │ JSON   │ │ CSV  │ │  HTML    │ │
│  └────────┘ └──────┘ └──────────┘ │
└─────────────────────────────────────┘
```

---

## 🛡️ Security Statement

### ⚠️ Important Notice

This tool is for **legal security testing and authorized penetration testing only**. Users must:

1. ✅ Ensure legal authorization for the test target
2. ✅ Comply with local laws and regulations and company policies
3. ✅ Do not use for illegal purposes or unauthorized testing
4. ✅ Bear full responsibility for test results

### Disclaimer

The developers are not responsible for any direct or indirect damages caused by the use of this tool. Users should bear all risks and consequences of using this tool.

---

## 📊 Project Screenshots

> Screenshots will be added in a future release.

---

## 🤝 Contributing

Welcome to contribute code, report issues, or suggest features!

### Contribution Steps

1. Fork this repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

### Development Standards

- Follow PEP 8 code style
- Add necessary comments and documentation
- Write test cases
- Maintain backward compatibility

---

## 📝 Changelog

### v1.1.0 (2026-05-18)

**Bug Fixes**
- ✅ Fixed window title display (changed from "API 黑盒测试工具" to "APIShield Scanner")
- ✅ Fixed ttk reference errors in manual mode history and environment variables windows
- ✅ Fixed file I/O error in live result writer (added closed file check)
- ✅ Fixed premature file closure in auto test finish handler
- ✅ Fixed target validation to support both single target and batch targets
- ✅ Updated all CLI example commands to use new filename `apishield_scanner.py`

**Enhanced Features**
- ✅ Auto mode now supports single target scanning (using "单目标 Base URL" or --targets)
- ✅ Improved error messages for target configuration
- ✅ Added graceful handling for pending results during scan completion
- ✅ Restored default behavior: show help when no arguments (similar to dirsearch)
- ✅ Fixed parameter table to match actual argparse implementation

### v1.0 (2026-05-13)

**Core Features**
- ✅ GUI and CLI dual mode support
- ✅ Automated path scanning
- ✅ Authorization comparison testing
- ✅ CORS security detection
- ✅ Manual request testing
- ✅ Sensitive information detection
- ✅ Multi-format report output

**Enhanced Features**
- ✅ Request history and favorites
- ✅ Environment variable support
- ✅ Query parameter URL encoding
- ✅ Target file import
- ✅ cURL command export

**Bug Fixes**
- ✅ Fixed GUI thread safety issues
- ✅ Fixed Session resource leak
- ✅ Fixed progress bar exceeding 100%
- ✅ Fixed Base URL null value validation
- ✅ Fixed sensitive information detection range
- ✅ Fixed CORS preflight request
- ✅ Fixed CORS risk judgment logic

---

## 👥 Authors

**0x66安全 Team**

- WeChat Official Account: **0x66安全** (ID: gh_e7b0ebced3de)
- GitHub: [@0x66-security](https://github.com/0x66-security)

Follow our official account for more security technology and tool updates!

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details

---

## 🙏 Acknowledgments

Thanks to the following open source projects:
- [requests](https://github.com/psf/requests) - HTTP client library
- [tkinter](https://docs.python.org/3/library/tkinter.html) - GUI framework
- All contributors and users

---

## 📮 Contact

- 👤 **Author**: 0x66安全 Team
- 💬 **WeChat Official Account**: 0x66安全 (ID: gh_e7b0ebced3de)
- 🐛 **Issue Reports**: [GitHub Issues](https://github.com/0x66-security/apisheild-scanner/issues)

---

## ⚠️ Disclaimer

This tool is for **authorized security testing and educational purposes only**. Users must:

1. ✅ Ensure explicit authorization for the target system
2. ✅ Comply with local laws and regulations
3. ✅ Do not use for illegal activities
4. ✅ Bear responsibility for consequences of using this tool

**The authors are not responsible for any misuse.**

---

<div align="center">

**If this project helps you, please give it a ⭐ Star!**

Made with ❤️ by [0x66安全 Team](https://mp.weixin.qq.com)

</div>
