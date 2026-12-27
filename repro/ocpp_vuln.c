#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
int extract(char *out,int outlen,char *token){ char *end;
  if(!out||!token) return -EINVAL;
  strncpy(out,token+1,outlen-1);           /* no NUL se token lungo */
  end=strchr(out,'"');                      /* scan oltre out[outlen] */
  if(end)*end='\0'; return 0; }
int main(){ char token[300]; token[0]='"'; memset(token+1,'A',298); token[299]=0;
  char *uid=malloc(128); memset(uid,'A',128);   /* adiacenza senza terminatore */
  extract(uid,128,token); printf("ocpp len=%zu\n",strlen(uid)); free(uid); return 0; }
