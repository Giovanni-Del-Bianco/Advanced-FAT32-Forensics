import struct

def check_vhd_mbr(file_path):
    try:
        with open(file_path, 'rb') as vhd_file:
            mbr = vhd_file.read(512)

            if len(mbr) != 512:
                print("Error: the file is not 512 bytes long.")
                return

            # MBR SANITY CHECK EXTRACTION (Slide 5)
            # The last two bytes (510 and 511) must be 55 AA (written in binary as \x55\xaa)
            signature = mbr[510:512]
            if signature == b'\x55\xaa':
                print("MBR signature is valid (0x55AA).")

            partition_table = mbr[446:510]
            if len(partition_table) == 64:
                print("The partition table has the correct size (64 bytes).")
                
                for i in range(4):
                    entry = partition_table[i * 16:(i + 1) * 16]
                    status = entry[0]
                    partition_type = entry[4]
                    start_sector = struct.unpack('<I', entry[8:12])[0]
                    total_sectors = struct.unpack('<I', entry[12:16])[0]

                    # If we find a FAT32 partition (0x0C or 0x0B), read its Volume ID
                    if i == 0 and (partition_type == 0x0C or partition_type == 0x0B):  
                        print("\nReading Volume ID starting from the first partition...")
                        # Pass the file and the starting sector (128) to the function
                        read_volume_id(vhd_file, start_sector)
            else:
                print("Error: the partition table is not 64 bytes long.")

    except FileNotFoundError:
        print(f"Error: file {file_path} does not exist.")
    except Exception as e:
        print(f"Error while reading the file: {e}")


def read_volume_id(file, start_sector):
    try:
        # 1. HOW TO MOVE WITHIN THE DISK? (Slide 16)
        # file.seek() moves the read cursor to a specific BYTE of the file.
        # If we start from sector 128 and each sector is 512 bytes,
        # the exact byte offset will be:
        offset_volume_id = start_sector * 512
        file.seek(offset_volume_id)
        
        # Read the 512 bytes of the Volume ID
        volume_id = file.read(512)

        if len(volume_id) != 512:
            print("Error: Volume ID does not contain a complete sector.")
            return

        # 2. METADATA EXTRACTION (Based on the table in Slide 13)
        # Offset 0x0B (11 decimal) - 2 bytes -> Bytes per sector
        bytes_per_sector = struct.unpack('<H', volume_id[11:13])[0]
        
        # Offset 0x0D (13 decimal) - 1 byte -> Sectors per cluster
        sectors_per_cluster = volume_id[13]
        
        # Offset 0x0E (14 decimal) - 2 bytes -> Reserved sectors
        reserved_sectors = struct.unpack('<H', volume_id[14:16])[0]
        
        # Offset 0x10 (16 decimal) - 1 byte -> Number of FATs
        num_fats = volume_id[16]
        
        # Offset 0x24 (36 decimal) - 4 bytes -> Sectors per FAT
        sectors_per_fat = struct.unpack('<I', volume_id[36:40])[0]
        
        # Offset 0x2C (44 decimal) - 4 bytes -> Root directory first cluster
        root_dir_cluster = struct.unpack('<I', volume_id[44:48])[0]
        
        # Offset 0x1FE (510 decimal) - 2 bytes -> Signature (sanity check)
        signature_val = struct.unpack('<H', volume_id[510:512])[0]

        # 3. PRINT RESULTS
        print("\nFAT32 Volume ID Details:")
        print(f"  Bytes per sector: {bytes_per_sector}")
        print(f"  Sectors per cluster: {sectors_per_cluster}")
        print(f"  Reserved sectors: {reserved_sectors}")
        print(f"  Number of FATs: {num_fats}")
        print(f"  Sectors per FAT: {sectors_per_fat}")
        print(f"  First cluster of the root directory: {root_dir_cluster}")
        print(f"  Signature: {hex(signature_val)}")

        # Signature verification (must be 0xAA55 in hexadecimal)
        if signature_val != 0xaa55:
            print(f"Warning: the signature is not 0xaa55 (found {hex(signature_val)}). The Volume ID may be corrupted.")

    except Exception as e:
        print(f"Error while reading the Volume ID: {e}")

# Start the program
check_vhd_mbr("FAT32.vhd")