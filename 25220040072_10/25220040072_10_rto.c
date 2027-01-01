/* Reconstructed standalone Week 10 estimator; not the missing TUN stack. */
#include <stdio.h>
#include <math.h>
int main(void) {
 double rtt[] = {100,120,90,110}, s=100, v=50, r=300;
 printf("100 %.4f %.4f %.4f\n",s,v,r);
 for(int i=1;i<4;i++){
   if(i==3) printf("timeout backoff %.4f; ambiguous RTT skipped\n",2*r);
   v=.75*v+.25*fabs(s-rtt[i]); s=.875*s+.125*rtt[i]; r=fmax(200,s+4*v);
   printf("%.0f %.4f %.4f %.4f\n",rtt[i],s,v,r);
 }
 return fabs(r-216.1328125)>1e-6;
}
