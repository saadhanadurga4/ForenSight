# ForenSight – Integrated Digital Forensics & Secure Data Sanitization Platform

## Problem Statement

Digital storage devices such as hard drives, SSDs, USB drives, and memory cards contain large amounts of sensitive information. When files are deleted, formatted, or lost due to storage corruption, they may still leave recoverable data traces.

Government agencies, law enforcement teams, cybersecurity professionals, and organizations face two major challenges:

- **Secure Data Destruction:** Permanently sanitizing sensitive information before storage devices are reused, transferred, or disposed of.
- **Digital Evidence Recovery:** Recovering deleted or damaged files during forensic investigations, including files that are fragmented across storage locations.

Existing solutions often handle data destruction and file recovery separately, requiring investigators to use multiple tools.

ForenSight addresses this challenge by integrating secure data sanitization, advanced file recovery, and forensic reporting into a single platform.

## Description

ForenSight is an integrated Digital Forensics and Secure Data Sanitization platform designed to help investigators recover deleted digital evidence and securely erase sensitive information.

The application provides three major functional modules: Secure Drive Eraser, Secure File & Folder Eraser, and Advanced File Carving & Recovery.

The recovery module scans storage images without depending on file system metadata, identifies files using their signatures, validates recovered file structures, and attempts to reconstruct fragmented files. It also provides confidence scores to help investigators evaluate recovery results.

The sanitization module supports controlled file and folder overwriting, metadata cleansing, batch operations, and virtual disk sanitization with verification.

To maintain forensic integrity, ForenSight includes examiner authentication, investigation case management, tamper-evident audit logging, and cryptographically signed investigation reports.

The application uses a sandbox-based execution environment to safely demonstrate destructive operations without directly modifying the host computer's physical drives.

## Key Features

- **Advanced File Recovery:** Recovers deleted files from storage images using signature-based and structural file carving techniques.
- **Fragmented File Reconstruction:** Attempts to reconstruct fragmented PNG, JPEG, and PDF files even when their fragments are stored at different locations.
- **Intelligent File Classification:** Validates recovered files, identifies their formats, detects duplicates, and assigns confidence scores.
- **Secure File & Folder Erasure:** Supports controlled multi-pass overwriting, batch operations, and post-erasure verification.
- **Secure Drive Sanitization:** Supports sandbox virtual disk sanitization and simulation with sector-level verification.
- **Metadata Cleansing:** Inspects and removes supported metadata from JPEG, PNG, PDF, and DOCX files.
- **Forensic Audit & Reporting:** Maintains tamper-evident audit logs and generates cryptographically signed JSON and PDF investigation reports.
- **Investigation Management:** Provides examiner authentication, case management, evidence tracking, and a centralized workstation interface.

## Technologies Used

- **Frontend:** React 19, TypeScript, Vite 6, Tailwind CSS v4
- **Backend:** Python 3.13, Flask 3.1
- **Database:** SQLite (Write-Ahead Logging)
- **File Recovery:** Python-based signature scanning, structural validation, and fragment reconstruction
- **Cryptography:** SHA-256, scrypt, Ed25519
- **Reporting:** ReportLab, JSON
- **Testing:** pytest, TypeScript compiler, Vite production build

## Tools Used

- Antigravity – AI-assisted development and code implementation
- Git – Version control
- GitHub – Source code hosting and collaboration
- Windows 11 – Development and execution environment
- Terminal / Command Prompt – Running the application and development commands
- pytest – Backend testing and validation

## Team Members

| Name | Roll Number | Role |
|---|---|---|
| Saadhana Durga S | [Your Roll Number] | [Your Role] |
| [Team Member 2] | [Roll Number] | [Role] |
| [Team Member 3] | [Roll Number] | [Role] |
| [Team Member 4] | [Roll Number] | [Role] |

## How to Run

**Prerequisites**

- Windows 11
- Python 3.11 or later
- Node.js 20 or later
- npm

**Installation and Execution**

1. Clone the repository:

   ```bash
   git clone https://github.com/saadhanadurga4/ForenSight.git
   ```

2. Navigate to the project directory:

   ```bash
   cd ForenSight
   ```

3. Run the application using the provided startup script:

   ```bash
   run_project.bat
   ```

4. The startup script checks dependencies, creates the Python virtual environment if required, installs dependencies, builds the frontend, and starts the backend server.

5. Open the application in your browser at:

   ```text
   http://127.0.0.1:5000
   ```

6. Complete examiner authentication and create an investigation case to begin using the application.

**Safety Note:** ForenSight currently performs destructive sanitization operations within its sandbox environment. Direct destructive writes to physical host drives and operating system boot drives are blocked. Software-based overwriting does not guarantee physical NAND erasure on SSDs or flash storage.

