#include <string.h>
#include <stdint.h>
#include <stdio.h>
#define OSDP_EVENT_MAX_DATALEN 64
#define REPLY_KEYPPAD_DATA_LEN 2
struct ev { int reader_no; int length; uint8_t data[OSDP_EVENT_MAX_DATALEN]; };
/* v4.4.0 osdp_cp.c:457-466 keypress path */
int decode(uint8_t *buf,int len){ struct ev event; int pos=0;
  if (len < REPLY_KEYPPAD_DATA_LEN) return -1;
  event.reader_no=buf[pos++]; event.length=buf[pos++];
  if ((len-REPLY_KEYPPAD_DATA_LEN)!=event.length) return -1;
  memcpy(event.data, buf+pos, event.length);  /* OOB se length>64 */
  return event.data[0]; }
int main(){ int N=200; uint8_t buf[2+200]; buf[0]=1; buf[1]=N; for(int i=0;i<N;i++) buf[2+i]=0x41;
  printf("osdp=%d\n", decode(buf,2+N)); return 0; }
