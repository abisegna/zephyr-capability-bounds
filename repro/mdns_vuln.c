#include <string.h>
#include <stdlib.h>
#include <stdio.h>
/* v4.4.0 subsys/net/lib/dns/resolve.c:2089-2092 */
int check(const char *query){ const char *ptr=strrchr(query,'.');
  if (ptr && !memcmp(ptr,(const void *){".local"},7)) return 1; return 0; }
int main(){ size_t n=strlen("host.io"); char *q=malloc(n+1); memcpy(q,"host.io",n+1);
  int r=check(q); printf("mdns=%d\n",r); free(q); return 0; }
