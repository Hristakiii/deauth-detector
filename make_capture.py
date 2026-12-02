from scapy.all import *

# Addreses: 
AP= "aa:ba:ba:de:00:01"
CLIENT= "11:22:33:44:55:66"
BROADCAST = "ff:ff:ff:ff:ff:ff"
SSID= "HomeNet"

frames= []
#First Beacon:
frames.append(RadioTap()/Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=AP, addr3=AP)/Dot11Beacon()/Dot11Elt(ID="SSID", info=SSID))
#Second Beacon:
frames.append (RadioTap()/Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=AP, addr3=AP)/Dot11Beacon()/Dot11Elt(ID="SSID", info=SSID))

#Probe Request and Response
frames.append(RadioTap()/Dot11(type=0, subtype=4, addr1=BROADCAST, addr2=CLIENT, addr3=BROADCAST)/Dot11ProbeReq()/Dot11Elt(ID="SSID", info=SSID))
frames.append(RadioTap()/Dot11(type=0, subtype=5, addr1=CLIENT, addr2=AP, addr3=AP)/Dot11ProbeResp()/Dot11Elt(ID="SSID", info=SSID))

#Authentication
frames.append(RadioTap()/Dot11(type=0, subtype=11, addr1=CLIENT, addr2=AP, addr3=AP)/Dot11Auth())

#Association Request and Response
frames.append(RadioTap()/Dot11(type=0, subtype=0, addr1=AP, addr2=CLIENT, addr3=AP)/Dot11AssoReq()/Dot11Elt(ID="SSID", info=SSID))
frames.append(RadioTap()/Dot11(type=0, subtype=1, addr1=CLIENT, addr2=AP, addr3=AP)/Dot11AssoResp())

#Data Data+CF-Ack and Data+CF-Poll frames
frames.append(RadioTap()/Dot11(type=2, subtype=0, addr1=CLIENT, addr2=AP, addr3=AP)/Raw(load=b"hello"))
frames.append(RadioTap()/Dot11(type=2, subtype=0, addr1=AP, addr2=CLIENT, addr3=AP)/Raw(load=b"go sleep"))
frames.append(RadioTap()/Dot11(type=2, subtype=0, addr1=CLIENT, addr2=AP, addr3=AP)/Raw(load=b"tired"))

#Deauth burst (attacker spoofing the AP to kick the client off)
for _ in range(10):
    frames.append(RadioTap()/Dot11(type=0, subtype=12, addr1=CLIENT, addr2=AP, addr3=AP)/Dot11Deauth(reason=7))



wrpcap("my_capture.pcap", frames)
print(f"wrote {len(frames)} frames")