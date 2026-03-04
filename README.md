# 🐱 meow-meow: Professional Network Isolation Utility

`meow-meow` is a production-grade Python utility designed for authorized network monitoring and device isolation. Built with a clean, decoupled architecture and robust error handling, it demonstrates the practical application of ARP-based network manipulation in a safe and controllable manner.

---

## ⚠️ Disclaimer

> [!IMPORTANT]
> **Use only on networks you own or have explicit permission to test.**
> Unauthorized use of this tool against systems or networks without permission is illegal and unethical. The authors and contributors assume no liability for misuse of this utility.

---

## 🚀 Overview

The primary goal of `meow-meow` is to provide a reliable method for isolating a specific device on a local network by manipulating the ARP tables of both the target and the gateway.

### Key Features

- **Clean Architecture**: Decoupled configuration, networking logic, and application engine.
- **Auto-Discovery**: Automatic detection of default network interface, gateway IP, and network range.
- **Robust Networking**: MAC address caching to minimize network noise and structured ARP restoration on exit.
- **Hardenened Execution**: Responsive termination using `threading.Event`, comprehensive input validation, and platform-specific checks (Linux, macOS, Windows).
- **Professional CLI**: Full `argparse` support with sane defaults and timestamped logging.

---

## 🏗️ Architecture

The project follows a modular design pattern to ensure maintainability and testability:

- **`Config`**: Manages the configuration lifecycle, including `.env` loading, CLI parsing, and validation.
- **`NetworkService`**: A stateless utility class encapsulating all `scapy` operations (ARP resolution, scanning, and system checks).
- **`MeowMeowEngine`**: The core orchestration engine that manages the lifecycle of a session (Prepare -> Spoof -> Restore).
- **`Device`**: A simple data model representing a network target.

---

## 🛠️ Installation

### Prerequisites

- **Python 3.8+**
- **Administrative Privileges** (sudo/Administrator)
- **Scapy Dependencies**:
  - **Linux**: `libpcap` (usually pre-installed)
  - **Windows**: [Npcap](https://npcap.com/) (Must be installed with "WinPcap API-compatible mode")

### Setup

1. **Clone the repository**:

   ```bash
   git clone <repository-url>
   cd meow-meow
   ```

2. **Create a virtual environment**:

   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## ⚙️ Configuration

`meow-meow` can be configured via environment variables in a `.env` file or directly through CLI arguments. CLI arguments always take precedence.

### Environment Variables (.env)

Create a `.env` file in the project root:

```env
# Target MAC address
TARGET_MAC=00:11:22:33:44:55

# Gateway IP (Optional - auto-detected if empty)
GATEWAY_IP=192.168.1.1

# Network Interface (Optional - auto-detected if empty)
INTERFACE=wlo1

# Scan interval in seconds
SCAN_INTERVAL=10
```

---

## 📖 Usage

Because `meow-meow` requires raw socket access, it must be run with administrative privileges. To ensure your virtual environment's dependencies are used, call the venv's Python interpreter with `sudo`.

### Basic Usage

```bash
sudo ./venv/bin/python3 meow_meow.py --target 00:11:22:33:44:55
```

### Advanced Usage

```bash
sudo ./venv/bin/python3 meow_meow.py \
    --target AA:BB:CC:DD:EE:FF \
    --gateway 192.168.1.254 \
    --interface eth0 \
    --interval 5
```

### CLI Arguments

| Argument      | Flag | Description             | Default        |
| ------------- | ---- | ----------------------- | -------------- |
| `--target`    | `-t` | Target MAC address      | `.env` or None |
| `--gateway`   | `-g` | Gateway IP address      | Auto-detected  |
| `--interface` | `-i` | Network interface       | Auto-detected  |
| `--interval`  | `-s` | Discovery scan interval | 10s            |

---

## 🧠 How it Works: ARP Isolation

1. **Discovery**: The tool scans the local network range for the IP associated with the provided `TARGET_MAC`.
2. **ARP Poisoning (The Spoof)**:
   - **To the Target**: We send ARP replies claiming that the Gateway's IP address maps to _our_ MAC address.
   - **To the Gateway**: We send ARP replies claiming that the Target's IP address maps to _our_ MAC address.
3. **Isolation**: By positioning ourselves as the intermediary for both the target and the gateway, we control the traffic flow. If IP forwarding is disabled on the host, the packets are dropped, effectively disconnecting the target from the internet.
4. **Restoration**: Upon exit (SIGINT/SIGTERM), the tool sends "Correct" ARP packets to both parties to repair their ARP tables and restore normal network flow.

---

## ⚠️ Known Limitations

1. **IP Forwarding**: If IP forwarding is enabled on your host system, `meow-meow` will act as a Man-in-the-Middle (MITM) rather than a disconnector. The tool provides a startup warning if this state is detected.
2. **Wireless Client Isolation**: Some professional APs (Access Points) implement "Client Isolation," which prevents wireless devices from seeing each other's ARP traffic. In such environments, ARP poisoning may be ineffective.
3. **Static ARP Tables**: Devices with hardcoded static ARP entries will ignore the spoofed replies.

---

## 👨‍💻 Development Guidelines

### Project Structure

```text
meow-meow/
├── meow_meow.py      # Main application entry point & logic
├── requirements.txt  # Python dependencies
├── .env              # Local configuration (Git ignored)
├── .env.example      # Template for environment variables
└── README.md         # Project documentation
```

### Extending the Tool

If you wish to add new features (e.g., a GUI or packet inspection), follow these guidelines:

- **Networking Logic**: Add new methods to `NetworkService`. Maintain its stateless nature.
- **Configuration**: Any new CLI flags or env vars should be added to the `Config` class.
- **Lifecycle**: For any new long-running processes, ensure they listen to `self.shutdown_event` in the `MeowMeowEngine`.

---

## 🛡️ Security Considerations

- **Raw Sockets**: This tool requires root access because it creates raw Ethernet frames. Always audit the code before running with elevated privileges.
- **MAC Masking**: When running on public or semi-private networks, be aware that your own MAC address is being broadcast as the new "owner" of the target and gateway IPs.
