# 🔍 GhostNet Pro - Advanced Network Scanner

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13.5-blue.svg" alt="Python Version">
  <img src="https://img.shields.io/badge/CustomTkinter-Modern%20GUI-green.svg" alt="GUI Framework">
  <img src="https://img.shields.io/badge/Nmap-Scanning-red.svg" alt="Nmap Integration">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License">
</p>

## 📋 Overview

**GhostNet Pro** is a sophisticated network reconnaissance and vulnerability assessment tool built with Python. It features a modern dark-themed GUI using CustomTkinter and provides comprehensive network scanning capabilities with real-time visualization and analysis.

## ✨ Features

### 🔍 **Advanced Scanning Capabilities**
- **Comprehensive Port Scanning** - Full range (1-65535) with service detection
- **OS Fingerprinting** - Operating system identification with accuracy percentages
- **Service Version Detection** - Detailed service enumeration with version information
- **Timing Optimization** - Multiple timing profiles for stealth and speed balancing
- **TOR Integration** - Anonymous scanning through TOR network (optional)

### 🎨 **Modern GUI Interface**
- **Dark Theme** - Professional cyber-security aesthetic
- **Real-time Updates** - Live console output and progress tracking
- **Interactive Topology Maps** - Network visualization with export capabilities
- **Tabbed Interface** - Organized dashboard, topology, scanning, ghost ops, config, and vulnerabilities
- **Responsive Design** - Adaptable to different screen sizes

### 📊 **Data Visualization & Analysis**
- **Live Results Tree** - Real-time scan results with color-coded status
- **Network Topology Mapping** - Visual representation of discovered hosts
- **Treemap Charts** - Service distribution and host analysis
- **Comprehensive Reporting** - Detailed scan summaries with security recommendations

### 🛡️ **Security & Stealth Features**
- **Stealth Mode** - Low-and-slow scanning techniques
- **Anonymous Operations** - TOR proxy integration
- **Configurable Timing** - Adjustable scan aggressiveness
- **Error Handling** - Robust error management and recovery

### 🔧 **Technical Features**
- **Multi-threaded Execution** - Concurrent scanning operations
- **SQLite Database** - In-memory scan data storage
- **Real-time Synchronization** - GUI and console output sync
- **Subprocess Management** - Safe command execution with monitoring
- **Extensible Architecture** - Modular design for easy expansion

## 🛠️ Requirements

### System Requirements
- **Operating System**: Linux (Parrot OS, Kali Linux, Ubuntu recommended)
- **Python**: 3.13.5 or higher
- **Root Privileges**: Required for certain scan types (SYN scans)

### Software Dependencies
- **nmap** - Network scanning tool
- **python3-tk** - Tkinter GUI framework
- **CustomTkinter** - Modern GUI components
- **matplotlib** - Data visualization
- **pandas** - Data analysis
- **numpy** - Numerical operations
- **Pillow (PIL)** - Image processing
- **squarify** - Treemap generation

### Optional Dependencies
- **tor** - Anonymous scanning
- **proxychains4** - Proxy chaining
- **metasploit-framework** - Vulnerability exploitation (future feature)

## 📦 Installation

### 1. Clone the Repository
```bash
git clone https://github.com/Qatwi//network_scanner.git
cd network_scanner
```

### 2. Install System Dependencies
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install nmap python3-tk python3-pip tor proxychains4

# Parrot OS/Kali Linux
sudo apt install nmap python3-tk python3-pip tor proxychains4
```

### 3. Install Python Dependencies
```bash
pip3 install customtkinter matplotlib pandas numpy pillow squarify
```

### 4. Verify Installation
```bash
# Check Python version
python3 --version

# Test nmap installation
nmap --version

# Test TOR (optional)
sudo systemctl start tor
```

## 🚀 Usage

### Basic Usage
```bash
# Run the scanner (requires root for full functionality)
sudo python3 war_room_gui.py
```

### GUI Navigation

#### 🏠 **Dashboard**
- System status overview
- Quick access to all features
- Real-time system monitoring

#### 🗺️ **Topology**
- Network visualization
- Interactive topology maps
- Export capabilities (PNG)

#### 🔍 **Scan**
- **Target Input**: IP address or network range (e.g., 192.168.1.1 or 192.168.1.0/24)
- **Port Range**: Default 1024-65535 (configurable)
- **Threads**: Concurrent scanning threads (default: 10)
- **Timing**: Scan aggressiveness (T4 recommended)
- **Options**: Nmap integration, TOR proxy

#### 👻 **Ghost Ops**
- Stealth scanning operations
- Advanced reconnaissance
- Anonymous scanning modes

#### ⚙️ **Config**
- System configuration
- Scan parameters
- GUI preferences

#### 🔓 **Vulnerabilities**
- Vulnerability scanning
- Security assessment
- Exploitation modules (planned)

### Command Line Examples

#### Basic Host Discovery
```python
target = "192.168.1.1"
ports = "1-1000"
# GUI will handle the rest
```

#### Network Range Scan
```python
target = "192.168.1.0/24"
ports = "1024-65535"
# Comprehensive network mapping
```

#### Stealth Mode Scan
```python
# Enable stealth mode in GUI
# Uses timing T5, reduced threads
# TOR integration available
```

## 📁 Project Structure

```
network_scanner/
├── 📄 war_room_gui.py          # Main GUI application
├── 📄 exploitation_engine.py   # Nmap scanning engine
├── 📄 execution_manager.py     # Subprocess management
├── 📄 scan_database.py         # Database operations
├── 📄 data_ops.py             # Data processing utilities
├── 📄 red_team_utils.py       # Utility functions
├── 📄 ops_logging.py          # Logging system
├── 📄 red_team_config.py      # Configuration management
├── 📄 README.md               # This file
└── 📁 __pycache__/            # Python cache files
```

### Architecture Overview

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   GUI Layer     │───▶│ Execution Layer  │───▶│  Engine Layer   │
│ (CustomTkinter) │    │ (Subprocess Mgmt)│    │   (Nmap Core)   │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                        │                        │
         ▼                        ▼                        ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│  Data Layer     │    │   Config Layer   │    │  Logging Layer  │
│   (SQLite)      │    │  (JSON/YAML)     │    │   (Watchdog)    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## 🔧 Configuration

### Default Settings
```python
# Scan Configuration
DEFAULT_PORTS = "1024-65535"
DEFAULT_THREADS = 10
DEFAULT_TIMEOUT = 2
GUI_UPDATE_INTERVAL = 200

# Network Settings
DEFAULT_TARGET = "192.168.1.1"
MAX_CONCURRENT_SCANS = 5

# GUI Settings
THEME = "dark"
COLOR_THEME = "blue"
FONT_FAMILY = "JetBrains Mono"
```

### Custom Configuration
Edit `red_team_config.py` or modify settings through the GUI Config tab.

## 🤝 Contributing

### Development Setup
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/new-feature`
3. Make your changes
4. Test thoroughly
5. Submit a pull request

### Code Standards
- **PEP 8** compliance
- **Type hints** for function parameters
- **Docstrings** for all functions and classes
- **Logging** for debugging and monitoring
- **Error handling** with appropriate exceptions

### Testing
```bash
# Run basic functionality tests
python3 -c "from war_room_gui import GhostNetPro; print('Import successful')"

# Test scanning engine
python3 -c "from exploitation_engine import NmapExecutionEngine; print('Engine loaded')"
```

## 📊 Performance Considerations

### Optimal Settings
- **Home Network**: Ports 1-1024, Threads 5-10, Timing T4
- **Enterprise Network**: Ports 1024-65535, Threads 20-50, Timing T3
- **Stealth Mode**: Ports 1-1000, Threads 1-2, Timing T5

### Memory Usage
- **Base Memory**: ~50MB
- **Per Host**: ~2MB additional
- **Large Networks**: Consider splitting scans

## 🐛 Troubleshooting

### Common Issues

#### GUI Won't Start
```bash
# Check Python version
python3 --version

# Verify CustomTkinter installation
python3 -c "import customtkinter; print('CTk OK')"

# Check Tkinter
python3 -c "import tkinter; print('Tk OK')"
```

#### Blank GUI on Startup
- Ensure all imports are successful
- Check CustomTkinter version compatibility
- Verify file permissions

#### Scan Fails
```bash
# Test nmap directly
sudo nmap -v 127.0.0.1

# Check root privileges
whoami

# Verify target reachability
ping -c 1 [target]
```

#### TOR Issues
```bash
# Start TOR service
sudo systemctl start tor

# Check TOR status
sudo systemctl status tor

# Test TOR connectivity
curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org
```

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

**This tool is for educational and authorized testing purposes only.**
- Only scan networks you own or have explicit permission to test
- Unauthorized scanning may violate laws and terms of service
- Use responsibly and ethically

## 🙏 Acknowledgments

- **Nmap** - The network mapping tool that powers the scanning engine
- **CustomTkinter** - Modern GUI framework
- **Matplotlib & Seaborn** - Data visualization libraries
- **Open Source Community** - For the amazing tools and libraries

---

<p align="center">
  <strong>Built with ❤️ for the cybersecurity community</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Made%20with-Python-1f425f.svg" alt="Made with Python">
  <img src="https://img.shields.io/badge/Open%20Source-Yes-green.svg" alt="Open Source">
  <img src="https://img.shields.io/badge/PRs-Welcome-blue.svg" alt="PRs Welcome">
</p>
