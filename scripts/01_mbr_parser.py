import struct

def check_vhd_mbr(file_path):
    try:
        with open(file_path, 'rb') as vhd_file:
            # Read the first sector (512 bytes)
            mbr = vhd_file.read(512)

            if len(mbr) != 512:
                print("Error: the file is not 512 bytes long.")
                return

            # The partition table starts at byte 446 and ends at byte 510
            partition_table = mbr[446:510]
            if len(partition_table) == 64:
                print("The partition table has the correct size (64 bytes).")
                
                # Analyze the 4 partitions (16 bytes each)
                for i in range(4):
                    # Extract the 16 bytes corresponding to partition 'i'
                    entry = partition_table[i * 16:(i + 1) * 16]
                    
                    # Extract useful fields (Type, LBA_Begin, Total Sectors)
                    # entry[4] is the fifth byte (Type)
                    partition_type = entry[4] 
                    
                    # entry[8:12] are the 4 bytes of the LBA. '<I' means Little-Endian 32-bit
                    start_sector = struct.unpack('<I', entry[8:12])[0]
                    
                    # entry[12:16] are the 4 bytes containing the total number of sectors
                    total_sectors = struct.unpack('<I', entry[12:16])[0]

                    print(f"Partition {i+1}:")
                    print(f"  Type: {hex(partition_type)}")
                    print(f"  Initial Sector: {start_sector}")
                    print(f"  Total Sectors: {total_sectors}")
            else:
                print("Error: the partition table is not 64 bytes long.")

    except FileNotFoundError:
        print(f"Error: the file {file_path} does not exist.")
    except Exception as e:
        print(f"Error while reading the file: {e}")

check_vhd_mbr("FAT32.vhd")