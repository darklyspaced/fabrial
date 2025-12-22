class IPv4Packet {
    // this would probably make the data packing a bit better and make less padding but i'd have to
    // investigate to see
  private:
    // 4 high bits are version, low 4 bits are ihl
    char version_ihl{};
    char tos{};
    char total_length[2]{};
    char identification[2]{};
    // 3 high bits are flags, low 13 bits are fragment offset
    char flags_fragoffset[2]{};
    char time_to_live{};
    char header_cksum[2]{};
    char source_address[4]{};
    char destination_address[4]{};
};
