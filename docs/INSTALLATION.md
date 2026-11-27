# REVERSEX — Installation & System Deployment Guide

**Document Reference:** RX-INS-001  
**Operating System:** Windows 10 / Windows 11 x64  
**Hardware Requirements:** 4+ CPU Cores, 16 GB+ RAM, 50 GB Free NVMe/SSD Storage  

---

## 1. Prerequisites

ReverseX is an offline-first Windows desktop application. Standard installation requires:
- **Operating System**: Windows 10 (Build 19041+) or Windows 11 x64
- **Python**: Python 3.10 through 3.13 x64
- **Build Tools / C++ Runtime**: Microsoft Visual C++ 2015-2022 Redistributable (x64)

---

## 2. Standard Installation Steps

### 2.1 Clone and Setup Environment
```powershell
# Clone the repository
git clone https://github.com/rafaysadiq-cys/ReverseX.git
cd ReverseX

# Create and activate a clean virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Upgrade pip and install core locked dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 2.2 Verify Core Engines
Run the built-in diagnostic self-test to verify Capstone disassembly, PE parsing, SQLite WAL mode, and GUI bindings:
```powershell
python -m pytest tests/ -v
```

### 2.3 Launch ReverseX
```powershell
python app/main.py
```

---

## 3. Air-Gapped / Offline Deployment

For secure defense, intelligence, or SCADA environments lacking internet connectivity:
1. Build an offline wheel bundle on an internet-connected staging machine:
   ```powershell
   pip download -r requirements.txt -d .\wheels
   ```
2. Transfer the `ReverseX/` directory along with `wheels/` via approved media to the air-gapped workstation.
3. Install offline:
   ```powershell
   pip install --no-index --find-links=.\wheels -r requirements.txt
   ```
4. ReverseX will operate completely offline with no outbound queries, zero phone-home calls, and full local analytical fidelity.
