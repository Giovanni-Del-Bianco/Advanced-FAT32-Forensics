# Low-Level Digital Forensics: Manual FAT32 Data Recovery

> **University Project | Data Security Systems Laboratory** 
> **| MSc Cybersecurity**
> A methodological deep dive into raw data extraction, bypassing automated forensic tools to analyze byte-level structures (MBR, VBR, FAT) and manually recover a deleted file from a raw disk image.

| Info | Details |
| :--- | :--- |
| **👤 Author** | **Giovanni Del Bianco** |
| **💻 Language** | **Python 3** (Custom Hex Parsers) |
| **🛠️ Techniques** | **Hexadecimal Analysis**, **Byte-level Struct Unpacking**, **Memory Offset Calculation** |
| **🧠 Key Concepts** | **Little-Endian Architecture**, **LBA (Logical Block Addressing)**, **MBR & Boot Sectors**, **FAT32 Directory Entries**, **File Carving & `0xE5` Deleted Markers**. |
| **🎯 Goal** | Analyze a raw USB drive image (`.vhd`), calculate precise sector offsets to navigate the FAT32 file system entirely by hand, locate the Root Directory, identify the `0xE5` deletion marker, and extract the physical clusters of a hidden, deleted file. |

---

## 🚨 The Scenario: Mission Briefing

### 1. The Evidence
In this digital forensics laboratory, we are tasked with analyzing a raw disk image named `FAT32.vhd`. This file represents a bit-by-bit copy of a USB drive allegedly used by an undercover agent.

At first glance, mounting the drive reveals a seemingly normal file system filled with random, benign data (photos, generic folders). However, intelligence suggests that a crucial secret instruction was deliberately **deleted** from the drive to prevent its discovery.

### 2. The Challenge: Anti-Forensics & Manual Analysis
While automated forensic suites (e.g., Autopsy, EnCase, FTK) can often recover deleted files with a single click, relying solely on these tools is a critical weakness for a security analyst. Threat actors frequently employ *Anti-Forensics* techniques—such as intentionally corrupting partition tables or malforming directory entries—to crash or deceive automated parsers.

*   **The Objective:** We must act as low-level forensic investigators. Our goal is to **manually reconstruct the file system hierarchy** by reading the raw hexadecimal bytes of the disk image, bypassing the operating system entirely.
*   **The Constraint:** We cannot rely on pre-built parsing libraries. We must write custom Python scripts to interpret the raw binary data, calculate our own memory offsets, and manually extract the deleted file's contents directly from the physical clusters.

### 3. The Threat Model of File Deletion
To succeed, we must understand the fundamental architecture of the FAT32 file system. When a user "deletes" a file or empties the Recycle Bin, the operating system **does not erase the physical data (the 1s and 0s)** from the disk. 

Instead, it performs two rapid operations:
1.  **The `0xE5` Marker:** It alters the very first byte of the file's name in the directory table to `0xE5` (Hex). This is a flag telling the OS: *"This file is deleted, hide it from the user."*
2.  **FAT Clearing:** It updates the File Allocation Table (FAT), marking the clusters that hold the file's data as `0x00000000` ("Free to be overwritten").

As long as new data has not been saved over those specific clusters, the original file content remains perfectly intact and readable to anyone who knows exactly where to look.


## 🧠 The Engineering Approach: Low-Level Forensics Pipeline

### "Precision Extraction, Not Automated Carving"
A common misconception about data recovery is that it simply involves scanning the entire drive for known file signatures (e.g., searching for the hex header `FF D8` for a JPEG). While this technique (File Carving) is valid, it completely ignores the original file names, directory structures, and metadata, making the investigation chaotic.

To successfully perform a manual forensic analysis of a FAT32 file system, a strict methodology is required. We must treat the disk image as a hierarchical map, calculating precise offsets to jump from one fundamental structure to the next.

### 🏗️ Exploit & Analysis Pipeline

```mermaid
graph TD
    A["Phase 1: MBR Analysis (Sector 0)"] -->|"Extract Partition Table"| B{"Locate Type Code 0x0C (FAT32)"}
    B -->|"Yes"| C["Phase 2: Calculate LBA Begin Offset"]
    B -->|"No"| A["Keep Analyzing Partitions"]
    C -->|"Read Sector 128"| D["Phase 3: VBR Parsing (Volume ID)"]
    D -->|"Extract Metadata (Reserved Sectors, FAT Size)"| E["Phase 4: Locate Data Region Offset"]
    E -->|"Calculate Target Byte Address"| F["Phase 5: Read Root Directory (Cluster 2)"]
    F -->|"Hex Dump Analysis"| G{"Search for 0xE5 (Deleted Marker)"}
    G -->|"No"| F["Keep Reading Directory Entries"]
    G -->|"Yes! 0xE5 Found"| H["Phase 6: Extract High/Low Cluster Bits"]
    H -->|"Reconstruct Starting Cluster Address"| I["Phase 7: Jump to Target Cluster (431)"]
    I -->|"Dump Raw Bytes to ASCII"| J["Success: Flag Recovered"]
```



## 🔬 Phase 1: MBR Analysis & Endianness (The Starting Point)

Our investigation begins at the absolute zero of the physical disk: **LBA 0 (Logical Block Addressing)**, also known as the Master Boot Record (MBR). 

The MBR is the first 512 bytes of a storage device. It does not contain files; it contains the Master Partition Table—the index that tells the Operating System where the actual file systems (like NTFS, Linux ext4, or FAT32) begin.

### Step 1: Parsing the Master Partition Table
Using our first Python script (`01_mbr_parser.py`), we open the `FAT32.vhd` image in binary read mode (`rb`). We extract the 64-byte Partition Table, which resides between bytes 446 and 510 of the MBR.

```python
# Extracting the 64 bytes of the partition table (from byte 446 to 510)
partition_table = mbr[446:510]
# ... [looping through the 4 possible 16-byte entries]
```

### Step 2: The Endianness Challenge
When analyzing raw hex data, we must account for the architecture. Windows and x86 systems store multi-byte numbers in **Little-Endian** format (the least significant byte is stored first). 
For example, if we see the bytes `80 00 00 00` on the disk, the actual integer value is not "80 million...", but rather `0x00000080` (which is 128 in decimal).

We use Python's `struct.unpack('<I', ...)` function to correctly interpret the 4-byte LBA address.

*   **Type Code:** We look for the 5th byte of the partition entry. We find `0x0C`, which universally signifies a FAT32 partition with LBA support.
*   **Initial Sector (LBA Begin):** We extract the starting sector of our target partition.

![MBR Analysis Result](img/mbr_analysis.png)
> *The output confirms the FAT32 partition begins at Sector 128.*

## 🔬 Phase 2: Volume Boot Record Parsing (The Blueprint)

Having discovered that our target FAT32 partition begins at **Sector 128**, we can no longer rely on the MBR. We must jump to this new offset to read the **Volume ID** (or Volume Boot Record - VBR).

The VBR is the absolute first sector of any FAT partition. It acts as the "blueprint" of the file system, containing crucial metadata needed to calculate the layout of the disk, such as the size of the clusters, the location of the File Allocation Tables (FAT), and the starting point of the Root Directory.

### Step 1: Navigating to the VBR Offset
Using our second script (`02_vbr_parser.py`), we calculate the exact byte offset to reach Sector 128. Since each physical sector is 512 bytes long:
`Offset = 128 * 512 = 65,536 bytes (0x10000)`

We use Python's `file.seek()` to jump precisely to this location in the `.vhd` file and read the next 512 bytes.

### Step 2: Extracting File System Metadata
The VBR contains specific data fields at rigid offsets. We unpack these binary values using our knowledge of the architecture:

*   **Bytes per Sector (Offset 0x0B):** 2 bytes (`<H`). Determines physical read sizes.
*   **Sectors per Cluster (Offset 0x0D):** 1 byte. Determines logical block sizes.
*   **Reserved Sectors (Offset 0x0E):** 2 bytes (`<H`). Crucial for skipping the boot area.
*   **Number of FATs (Offset 0x10):** 1 byte. Usually 2 (for redundancy).
*   **Sectors per FAT (Offset 0x24):** 4 bytes (`<I`). The massive index tables.
*   **Root Directory Cluster (Offset 0x2C):** 4 bytes (`<I`). Where the main folder begins.

Finally, we validate the sector by checking the last two bytes for the standard boot signature (`0x55AA`).

![VBR Metadata Parsing](img/vbr_metadata.png)
> *The output reveals our essential parameters: The Root Directory is located at Cluster 2, and the Reserved Area spans 7,022 sectors.*


## 📐 Phase 3: The Math of the File System (Calculating Target Offsets)

We now face a fundamental forensic problem: **Logical vs. Physical Addressing**.
The disk only understands physical bytes and sectors. However, the file system manages data in logical units called **Clusters** (blocks of sectors).

From Phase 2, we learned the Root Directory is at **Cluster 2**. We cannot simply tell the disk "go to Cluster 2." We must calculate its exact physical byte address.

### Step 1: Locating the Data Region
In FAT32, the disk is divided into three main areas sequentially:
1.  **Reserved Region:** (Boot sectors, VBR). Length: 7,022 sectors.
2.  **FAT Region:** The allocation tables. Length: 2 copies * 585 sectors = 1,170 sectors.
3.  **Data Region:** Where files and directories actually live.

To find where the Data Region *begins*, we must bypass the first two areas starting from our partition base (Sector 128).

**Formula (in sectors):**
`Data_Region_Start = LBA_Begin + Reserved_Sectors + (Num_FATs * Sectors_per_FAT)`
`128 + 7022 + 1170 = 8320`

### Step 2: Aligning the Logical Clusters
By FAT32 design, the first two clusters (Cluster 0 and Cluster 1) are reserved. The very first assignable data cluster is **Cluster 2**. To mathematically align the start of the Data Region with a theoretical "Cluster 0" baseline (making future offset calculations easier), we adjust the formula:

`Base_Cluster_Offset = (Data_Region_Start / Sectors_per_Cluster) - 2`
`Base_Cluster_Offset = (8320 / 2) - 2 = 4158`

*Note: 4158 is the "virtual" block position (in 1KB chunks) of Cluster 0 relative to the start of the disk.*

### Step 3: Jumping to the Root Directory (Cluster 2)
To read our target Root Directory (Cluster 2), we calculate its exact byte address:
`Target_Byte_Offset = (Base_Cluster_Offset + Target_Cluster) * Cluster_Size_Bytes`
`Target_Byte_Offset = (4158 + 2) * 1024 = 4,259,840 bytes (0x410000)`

With this precise mathematical calculation, our third script (`03_file_recovery.py`) can `seek()` directly to the heart of the file system to hunt for our deleted evidence.


## 🕵️‍♂️ Phase 4: Locating the Ghost (The `0xE5` Marker)

With our calculated offset, we jump directly into the **Root Directory** (Cluster 2) and dump its raw hexadecimal contents. 

Unlike modern file systems (like NTFS) that use complex B-Trees, a FAT32 directory is essentially a flat, linear table. Every file or subfolder inside the directory is described by a **32-byte Directory Entry**. These 32 bytes contain all the metadata: the filename, extension, attributes, timestamps, file size, and the critical pointer to the data's starting cluster.

### Step 1: Hex Dump & ASCII Analysis
We output the 1KB cluster data both in raw Hex and printable ASCII characters. Scanning the ASCII output, we can clearly identify human-readable directory names such as `SYSTEM~1`, `DIR1`, and `$RECYCLEBIN`.

![Root Directory Hex Dump](img/root_dir_dump.png)
> *The raw dump of Cluster 2. Notice the structured 32-byte blocks and the fragmented Long File Names (LFN/VFAT).*

### Step 2: Spotting the Deletion Flag
To find the deleted secret, we must scan the raw hex for the Operating System's deletion signature. When a file is deleted, the OS replaces the very first character of its filename (byte 0 of its 32-byte entry) with the hex value **`0xE5`**.

By analyzing the entries, we locate a 32-byte block starting with `E5`. The ASCII representation nearby hints at a deleted text file (e.g., `...ECRET TXT`).

### Step 3: Reconstructing the Target Cluster Address
Finding the deleted entry is only half the battle. We now need to know *where* the actual text of the file is stored. This information is split into two separate 16-bit (2-byte) fields within the 32-byte entry:
*   **High Bytes (Offset 0x14):** `00 00`
*   **Low Bytes (Offset 0x1A):** `AF 01`

Remembering the **Little-Endian** architecture, we reverse the bytes and concatenate them to form the 32-bit starting cluster address:
1. Low Bytes: `01 AF`
2. High Bytes: `00 00`
3. Combined Hex: `0x000001AF`

Converting `0x01AF` to decimal gives us **431**. The physical data of our deleted secret file begins exactly at **Cluster 431**.



## 🚀 Phase 5: The Recovery (Extracting the Evidence)

We now have the precise coordinates of the ghost data. We update our Python extraction script (`03_file_recovery.py`), changing our target from the Root Directory (Cluster 2) to the newly discovered evidence cluster:

```python
target_cluster_number = 431
read_cluster_from_vhd(vhd_file_path, cluster_size_bytes, target_cluster_number)
```

We execute the script one final time. The program calculates the new physical byte offset (`(4158 + 431) * 1024`), jumps past the boot sectors, past the FAT tables, past the active data, and lands directly on the unallocated space.

![Flag Recovered](img/flag_recovered.png)
> *Success. The script dumps the raw bytes of Cluster 431, revealing the hidden flag: `{challenge_solved}`.*

### 💥 Post-Mortem: The FAT Table Limitation (File Carving)
Why was this recovery so straightforward? Because the secret text file was small (under 1KB) and fit entirely within a single cluster (Cluster 431). 

If the deleted file had been a 50MB video, it would have been fragmented across thousands of clusters. In a normal scenario, the **File Allocation Table (FAT)** acts as a linked list, telling the OS which cluster to read next. 
However, as part of the deletion process, the OS overwrites the FAT entries for the deleted file with `0x00000000` (marking them as free). The linked list is destroyed.

While we can easily find the *starting* cluster (431) using the `0xE5` directory entry, finding the subsequent pieces of a fragmented deleted file requires advanced **File Carving** techniques (analyzing file headers, footers, and entropy), as the FAT no longer provides a map.



## 🎓 Key Takeaways & Skills Demonstrated

This laboratory exercise was a profound lesson in memory architecture, raw data structures, and the mechanics of low-level Digital Forensics.

*   **Anti-Forensics Awareness:** Demonstrated that relying solely on GUI tools is insufficient; raw hex analysis is critical when partition tables or directory entries are intentionally obfuscated.
*   **Byte-Level Struct Parsing:** Proficient use of Python (`struct.unpack`) to parse raw binary files, handling Little-Endian constraints and specific memory offsets.
*   **File System Architecture:** Deep understanding of the FAT32 layout (MBR, VBR, Reserved Sectors, FAT Tables, Data Region) and the mathematical formulas required to translate Logical Clusters into Physical Byte Offsets.
*   **Data Recovery Fundamentals:** Practical application of identifying `0xE5` deletion markers and reconstructing fragmented 32-bit memory pointers to extract "lost" evidence directly from unallocated space.


## 🛠️ How to Reproduce

To experience the manual forensic recovery process firsthand, follow these steps.

### Prerequisites
*   A standard terminal/command line environment.
*   **Python 3.x** installed.
*   No external libraries are required (only built-in modules like `struct` and `os` are used).

### Execution Steps

**1. Clone the repository:**
```bash
git clone https://github.com/Giovanni-Del-Bianco/Advanced-FAT32-Forensics.git
cd Advanced-FAT32-Forensics
```

**2. Prepare the Evidence:**
Ensure the raw disk image file `FAT32.vhd` is located in the root directory of the project. *(Note: If the file was compressed for GitHub storage, unzip it first).*

**3. Phase 1: Parse the MBR**
Run the first script to read Sector 0 and locate the start of the FAT32 partition.
```bash
python scripts/01_mbr_parser.py
```
*Expected Output: Identification of Partition 1 (Type 0x0c) starting at LBA 128.*

**4. Phase 2: Extract Volume Metadata**
Run the second script to jump to the VBR and parse the file system architecture.
```bash
python scripts/02_vbr_parser.py
```
*Expected Output: Extraction of cluster sizes, reserved sectors, and the `0x55AA` validation signature.*

**5. Phase 3 & 4: Root Directory Dump & Recovery**
Run the final script. By default, it calculates the offset and dumps the Root Directory (Cluster 2) to reveal the `0xE5` deleted entries.
```bash
python scripts/03_file_recovery.py
```
*Expected Output: Hex/ASCII dump showing directory names and the `...ECRET TXT` deleted file indicator.*

**6. Phase 5: Extract the Secret**
*   Open `scripts/03_file_recovery.py` in a text editor.
*   Scroll to the bottom and change `target_cluster_number = 2` to `target_cluster_number = 431` (the cluster we calculated from the `0xE5` entry).
*   Run the script again:
```bash
python scripts/03_file_recovery.py
```
*Expected Output: The raw bytes of Cluster 431 will be dumped, revealing the `{challenge_solved}` flag in plain text.*


### Conclusion
By employing a rigorous, mathematical methodology, we bypassed the Operating System's abstraction layers to interact directly with the storage medium, successfully extracting confidential information that was supposed to be destroyed.

---
> *Disclaimer: This project was created for educational purposes within a university laboratory environment. The techniques demonstrated are for studying Digital Forensics and should only be used on systems or images you own or have explicit permission to investigate.*


## 📜 License

This project is released under the MIT License. For full details, please consult the LICENSE file included in the repository.
