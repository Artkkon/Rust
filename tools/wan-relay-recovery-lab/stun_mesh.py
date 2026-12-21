import os,socket,struct,secrets,ipaddress
local=os.environ['DH_BIND']; port=int(os.environ['DH_PORT'])
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.bind((local,port));s.settimeout(8)
 dst=(socket.gethostbyname('stun.cloudflare.com'),3478)
 tid=secrets.token_bytes(12); s.sendto(struct.pack('!HHI',1,0,0x2112a442)+tid,dst)
 data,src=s.recvfrom(4096)
 assert src==dst and data[:2]==b'\x01\x01' and data[4:8]==b'\x21\x12\xa4\x42' and data[8:20]==tid
 i=20; found=False
 while i+4<=len(data):
  typ,n=struct.unpack_from('!HH',data,i);v=data[i+4:i+4+n];i+=4+((n+3)//4)*4
  if typ in (1,32) and len(v)>=8 and v[1]==1:
   p,ip=struct.unpack('!HI',v[2:8])
   if typ==32:p^=0x2112;ip^=0x2112a442
   print('/ip4/'+str(ipaddress.IPv4Address(ip))+'/udp/'+str(p)+'/quic-v1',flush=True);found=True;break
 assert found
