from scapy.all import IP, TCP, UDP
import numpy as np
import pandas as pd
import numpy as np
from scapy.all import IP, TCP, UDP
def extract_features(packet):

    if not packet.haslayer(IP):
        return None

    features = {}

    try:
        features['Destination Port'] = packet.dport if hasattr(packet, 'dport') else 0
        features['Flow Duration'] = 1

        features['Total Fwd Packets'] = 1
        features['Total Backward Packets'] = 0

        packet_len = len(packet)

        features['Total Length of Fwd Packets'] = packet_len
        features['Total Length of Bwd Packets'] = 0

        features['Fwd Packet Length Max'] = packet_len
        features['Fwd Packet Length Min'] = packet_len
        features['Fwd Packet Length Mean'] = packet_len
        features['Fwd Packet Length Std'] = 0

        features['Flow Bytes/s'] = packet_len
        features['Flow Packets/s'] = 1

        if packet.haslayer(TCP):
            flags = packet[TCP].flags

            features['SYN Flag Count'] = int(flags & 0x02 != 0)
            features['ACK Flag Count'] = int(flags & 0x10 != 0)
            features['RST Flag Count'] = int(flags & 0x04 != 0)
            features['FIN Flag Count'] = int(flags & 0x01 != 0)

        else:
            features['SYN Flag Count'] = 0
            features['ACK Flag Count'] = 0
            features['RST Flag Count'] = 0
            features['FIN Flag Count'] = 0

        return features

    except:
        return None