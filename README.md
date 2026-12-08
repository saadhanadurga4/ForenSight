# ForenSight – Integrated Digital Forensics & Secure Data Sanitization Platform

## Problem Statement

With the increasing use of digital storage devices such as hard drives, SSDs, USB drives, and memory cards, organizations and individuals face two major challenges: securely destroying sensitive information and recovering deleted digital evidence.

When files are deleted, formatted, or lost due to storage corruption, important information may still remain on storage devices. This creates challenges for law enforcement agencies, government organizations, cybersecurity professionals, and digital forensic investigators.

Existing solutions often provide separate tools for data destruction and file recovery, making forensic investigations more complex and time-consuming.

There is a need for a unified platform that can securely sanitize digital data while also recovering deleted, damaged, and fragmented files, maintaining evidence integrity and providing reliable forensic reports.

## Description

ForenSight is an integrated Digital Forensics and Secure Data Sanitization platform developed to combine secure data destruction and advanced digital evidence recovery within a single workstation.

The platform consists of three major functional modules: Secure Drive Eraser, Secure File & Folder Eraser, and Advanced File Carving & Recovery.

The Advanced File Recovery module scans storage images to identify deleted files using file signatures and structural validation. It attempts to reconstruct fragmented files even when their data fragments are stored at different locations. Recovered files are classified based on their validity and assigned confidence scores to help investigators evaluate recovery results.

The Secure File & Folder Eraser module supports controlled multi-pass overwriting, selective file and folder sanitization, batch operations, metadata cleansing, and erasure verification.

The Secure Drive Eraser module provides storage device inventory, sandbox virtual disk sanitization, and simulation-based drive erasure with sector-level verification.

For maintaining forensic integrity, ForenSight includes examiner authentication, investigation case management, tamper-evident audit logging, cryptographic verification, and signed JSON and PDF forensic reports.

The application uses a sandbox-based execution environment to safely demonstrate recovery and sanitization operations without directly performing destructive writes on the host computer's physical drives.

## Key Features

- **Advanced File Carving and Recovery:** Identifies and recovers deleted files using signature-based and structural file carving techniques.
- **Fragmented File Reconstruction:** Attempts to reconstruct fragmented PNG, JPEG, and PDF files from non-contiguous storage locations.
- **Intelligent File Classification:** Validates recovered files, identifies file formats, detects duplicates, and assigns confidence scores.
- **Secure File and Folder Erasure:** Provides controlled multi-pass overwriting, selective deletion, batch sanitization, and post-erasure verification.
- **Secure Drive Sanitization:** Supports sandbox virtual disk sanitization and simulation with sector-level verification.
- **Metadata Cleansing:** Inspects and removes supported metadata from JPEG, PNG, PDF, and DOCX files.
- **Forensic Audit and Reporting:** Maintains tamper-evident audit logs and generates cryptographically signed JSON and PDF forensic reports.
- **Investigation Management:** Provides examiner authentication, case management, evidence tracking, and a centralized digital forensics workstation.

## Technologies Used

- **Frontend:** React 19, TypeScript, Vite 6, Tailwind CSS v4
- **Backend:** Python 3.13, Flask 3.1
- **Database:** SQLite (Write-Ahead Logging)
- **File Recovery:** Python-based signature scanning, structural validation, and fragmented-file reconstruction
- **Cryptography:** SHA-256, scrypt, Ed25519
- **Reporting:** ReportLab, JSON
- **Testing:** pytest, TypeScript Compiler, Vite Production Build

## Tools Used

- Antigravity – AI-assisted development and implementation
- Git – Version control
- GitHub – Source code hosting and collaboration
- Windows 11 – Development and execution environment
- Terminal / Command Prompt – Application execution and development commands
- pytest – Backend testing and validation

## Team Members

| Name | Roll Number | Role |
|---|---|---|
| Saadhana Durga S | 7376252IT316 | Team Leader |
| Ananthika S | 7376252IT112 | Team Member |
| Sampavi S | 7376252IT321 | Team Member |
| Devika T | 7376252IT141 | Team Member |
| Dharshini N | 7376252BT122 | Team Member |
| Tarunnika H | 7376252BT211 | Team Member |

## How to Run

**Prerequisites**

- Windows 11
- Python 3.11 or later
- Node.js 20 or later
- npm

**Installation and Execution**

1. Clone the GitHub repository:

   ```bash
   git clone https://github.com/saadhanadurga4/ForenSight.git
   ```

2. Navigate to the project directory:

   ```bash
   cd ForenSight
   ```

3. Run the provided startup script:

   ```bash
   run_project.bat
   ```

4. The startup script automatically checks the required dependencies, creates the Python virtual environment if necessary, installs backend and frontend dependencies, builds the frontend, and starts the backend server.

5. Open the application in your browser:

   ```text
   http://127.0.0.1:5000
   ```

6. Complete examiner authentication and create an investigation case to start using ForenSight.

**Safety Note:** Destructive sanitization operations are restricted to the application's sandbox environment. Direct destructive writes to physical host drives and operating system boot drives are blocked. Software overwriting does not guarantee physical NAND erasure on SSDs or flash storage.

