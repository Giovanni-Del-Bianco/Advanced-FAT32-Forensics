import os

def read_cluster_from_vhd(file_path, cluster_size, target_cluster):
    try:
        # The constant 4158 comes from the formula (Slide 19):
        # (LBA_Begin + Reserved_sectors + (Num_FATs * Sectors_per_FAT)) / sectors_per_cluster - 2
        # (128 + 7022 + (2 * 585)) / 2 - 2 = 4158
        base_cluster_offset = 4158
        
        # Compute the exact byte offset where the cluster we want to read is located
        # (4158 + 2) * 1024 (cluster size)
        target = (base_cluster_offset + target_cluster) * cluster_size
        
        with open(file_path, "rb") as vhd_file:
            # Move the read cursor to that exact offset
            vhd_file.seek(target)

            # Read exactly one cluster (1024 bytes)
            cluster_data = vhd_file.read(cluster_size)

            # --- PRINT THE CONTENT ---
            print(f"Hexadecimal content of cluster {base_cluster_offset + target_cluster}:")
            
            # Format the output to display it like a hexadecimal editor (as shown in slide 23)
            # Print the bytes in hexadecimal format
            hex_output = cluster_data.hex(' ')
            print(hex_output)
            
            # Also print the bytes as ASCII characters (only printable characters)
            print(f"\nASCII content of cluster {base_cluster_offset + target_cluster}:")
            ascii_string = "".join([chr(b) if 32 <= b <= 126 else "." for b in cluster_data])
            print(ascii_string)

    except FileNotFoundError:
        print(f"Error: file {file_path} does not exist.")
    except Exception as e:
        print(f"Error while reading the file: {e}")


vhd_file_path = "FAT32.vhd"  
cluster_size_bytes = 1024       # From Step 2: 2 sectors * 512 bytes = 1024 bytes (1 KB)
target_cluster_number = 431     # From Step 2: the root directory is located at cluster 2

read_cluster_from_vhd(vhd_file_path, cluster_size_bytes, target_cluster_number)