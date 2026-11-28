/* MF601SLT stock Android QMI diagnostic and explicit temporary preferences.
 * Default invocation is read only. No direct DIAG NV writes.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <pthread.h>

typedef void *(*service_fn)(int,int,int);
typedef int (*get_any_fn)(void *,void *);
typedef void (*ind_fn)(void *,unsigned,void *,unsigned,void *);
typedef int (*init_fn)(void *,void *,ind_fn,void *,void *,void **);
typedef int (*raw_fn)(void *,unsigned,void *,unsigned,void *,unsigned,unsigned *,unsigned);
typedef int (*release_fn)(void *);

static uint64_t reported_capability=0, reported_preference=0;
static uint16_t u16(const unsigned char *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1]<<8);
}
static uint64_t u64(const unsigned char *p) {
    uint64_t v=0;
    for(unsigned i=0;i<8;i++) v|=(uint64_t)p[i]<<(8*i);
    return v;
}
static void mask(const char *label, const unsigned char *p) {
    uint64_t v=u64(p);
    printf("%s: 0x%016llX\nBANDS:",label,(unsigned long long)v);
    for(unsigned i=0;i<64;i++) if((v>>i)&1) printf(" B%u",i+1);
    printf("\nB20: %s\n",(v&(1ULL<<19))?"YES":"NO");
}
static int parse(const unsigned char *b,unsigned n,int dms,unsigned msg) {
    unsigned off=0, result_seen=0; int success=0;
    const unsigned char *lte=NULL,*ext=NULL; unsigned extlen=0;
    while(off<n) {
        if(n-off<3) {puts("TRUNCATED TLV");return 1;}
        unsigned t=b[off], l=u16(b+off+1); off+=3;
        if(l>n-off) {puts("INVALID TLV LENGTH");return 1;}
        const unsigned char *p=b+off;
        printf("TLV 0x%02X LEN %u:",t,l);
        for(unsigned j=0;j<l;j++) printf(" %02X",p[j]);
        puts("");
        if(t==2&&l==4) {
            result_seen++;
            success=u16(p)==0&&u16(p+2)==0;
            printf("QMI RESULT=%u ERROR=%u\n",u16(p),u16(p+2));
        }
        if(!dms&&msg==0x0021&&t==0x10&&l>=2) {
            unsigned count=u16(p), pos=2;
            for(unsigned i=0;i<count;i++) {
                if(l-pos<6) {puts("TRUNCATED NETWORK ENTRY");break;}
                unsigned st=p[pos+4], sl=p[pos+5];
                if(l-pos-6<sl) {puts("TRUNCATED NETWORK NAME");break;}
                printf("PLMN=%03u-%02u STATUS=0x%02X %s %s %s NAME=%.*s\n",
                       u16(p+pos),u16(p+pos+2),st,
                       st&2?"AVAILABLE":"",st&16?"FORBIDDEN":"",
                       st&32?"NOT_FORBIDDEN":"",(int)sl,(const char *)(p+pos+6));
                pos+=6+sl;
            }
        }
        if(!dms&&msg==0x0021&&t==0x11&&l>=2&&l==2u+5u*u16(p)) {
            for(unsigned i=0;i<u16(p);i++) {
                const unsigned char *e=p+2+5*i;
                printf("PLMN=%03u-%02u RADIO=%u\n",u16(e),u16(e+2),e[4]);
            }
        }
        if(!dms&&msg==0x0034&&t==0x16&&l==1)
            printf("NETWORK SELECTION=%s\n",p[0]==0?"AUTO":p[0]==1?"MANUAL":"UNKNOWN");
        if(!dms&&msg==0x0034&&t==0x1B&&l==5)
            printf("MANUAL PLMN=%03u-%02u\n",u16(p),u16(p+2));
        if(!dms&&msg==0x004D&&t==0x19&&l==29) {
            if(p[6]) printf("LTE NETWORK FORBIDDEN=%u\n",p[7]);
            if(p[16]) printf("LTE REGISTRATION REJECT DOMAIN=%u CAUSE=%u\n",p[17],p[18]);
            else puts("LTE REGISTRATION REJECT CAUSE NOT AVAILABLE");
            if(p[19]) printf("LTE PLMN=%.3s-%.2s\n",(const char *)(p+20),(const char *)(p+23));
        }
        if(!dms&&msg==0x0034&&t==0x11&&l==2)
            printf("RAT MODE MASK=0x%04X\n",u16(p));
        if((dms||msg==0x0034)&&t==(dms?0x10:0x15)&&l==8) lte=p;
        if(!dms&&msg==0x0024&&t==1&&l>=5&&l==5u+p[4]) {
            printf("REGISTRATION=%u CS_ATTACH=%u PS_ATTACH=%u NETWORK_TYPE=%u\n",p[0],p[1],p[2],p[3]);
            printf("RADIO INTERFACES:");
            for(unsigned i=0;i<p[4];i++) printf(" %u",p[5+i]);
            puts("");
        }
        if(!dms&&msg==0x0031&&t==1&&l>=1&&l==1u+5u*p[0]) {
            for(unsigned i=0;i<p[0];i++) {
                const unsigned char *e=p+1+5*i;
                printf("RF RADIO=%u BAND_CLASS=%u CHANNEL=%u\n",e[0],u16(e+1),u16(e+3));
            }
        }
        if(!dms&&msg==0x0043&&t==0x13&&l>=19&&l==19u+10u*p[18]) {
            printf("LTE SERVING EARFCN=%u PCI=%u TAC=%u\n",u16(p+10),u16(p+12),u16(p+4));
            for(unsigned i=0;i<p[18];i++) {
                const unsigned char *e=p+19+10*i;
                printf("LTE CELL EARFCN=%u PCI=%u RSRP=%.1f RSRQ=%.1f RSSI=%.1f\n",
                       u16(p+10),u16(e),(double)(int16_t)u16(e+4)/10,
                       (double)(int16_t)u16(e+2)/10,(double)(int16_t)u16(e+6)/10);
            }
        }
        if(!dms&&msg==0x0043&&t==0x14&&l>=2) {
            unsigned pos=2;
            for(unsigned i=0;i<p[1];i++) {
                if(l-pos<6) {puts("TRUNCATED LTE FREQUENCY");break;}
                unsigned ch=u16(p+pos), count=p[pos+5];pos+=6;
                if(l-pos<10u*count) {puts("TRUNCATED LTE CELLS");break;}
                for(unsigned j=0;j<count;j++) {
                    const unsigned char *e=p+pos+10*j;
                    printf("LTE NEIGHBOR EARFCN=%u PCI=%u RSRP=%.1f RSRQ=%.1f RSSI=%.1f\n",
                           ch,u16(e),(double)(int16_t)u16(e+4)/10,
                           (double)(int16_t)u16(e+2)/10,(double)(int16_t)u16(e+6)/10);
                }
                pos+=10u*count;
            }
        }
        if(!dms&&msg==0x004F&&t==0x14&&l==6) {
            printf("LTE RSSI=%d dBm RSRQ=%d dB RSRP=%d dBm SNR=%.1f dB\n",
                   (int)(int8_t)p[0],(int)(int8_t)p[1],(int)(int16_t)u16(p+2),
                   (double)(int16_t)u16(p+4)/10.0);
        }
        if(dms&&t==0x12){ext=p;extlen=l;}
        off+=l;
    }
    if(result_seen!=1||!success){puts("QMI REQUEST FAILED");return 1;}
    if(!dms&&msg!=0x0034) return 0;
    if(lte) {
        if(dms) reported_capability=u64(lte); else reported_preference=u64(lte);
        mask(dms?"DMS LTE CAPABILITY":"NAS LTE PREFERENCE",lte);
    }
    else puts("LTE MASK TLV NOT RETURNED");
    if(ext&&extlen>=2&&extlen==2+2u*u16(ext)){
        printf("DMS EXTENDED LTE BANDS:");
        for(unsigned i=0;i<u16(ext);i++)printf(" B%u",u16(ext+2+2*i));
        puts("");
    }
    return lte?0:1;
}
static int query(void *svc,get_any_fn any,init_fn init,raw_fn raw,
                 release_fn release,unsigned msg,int dms,const char *name,unsigned char *request,unsigned request_len,unsigned timeout) {
    /* qmi_service_info is five unsigned words in Qualcomm CCI.
       Extra aligned storage keeps older ABI differences bounded. */
    uint64_t info[32]={0};
    void *client=NULL;
    unsigned char response[8192]={0},empty=0;
    unsigned n=0;
    printf("\n%s (0x%04X)\n",name,msg);
    if(!svc){puts("SERVICE OBJECT VERSION MISMATCH");return 1;}
    int rc=any(svc,info);
    printf("GET SERVICE: %d\n",rc);
    if(rc)return 1;
    rc=init(info,svc,NULL,NULL,NULL,&client);
    printf("CLIENT INIT: %d\n",rc);
    if(rc||!client)return 1;
    rc=raw(client,msg,request_len?request:&empty,request_len,response,sizeof(response),&n,timeout);
    printf("TRANSPORT: %d RESPONSE LENGTH: %u\n",rc,n);
    int ret=rc||n>sizeof(response)?1:parse(response,n,dms,msg);
    printf("CLIENT RELEASE: %d\n",release(client));
    return ret;
}

/* PDC selected configuration: the acknowledgement is not the result.
 * The separate indication is captured before releasing the client. */
static pthread_mutex_t pdc_mutex=PTHREAD_MUTEX_INITIALIZER;
static unsigned char pdc_ind[1024];
static unsigned pdc_ind_len;
static void pdc_cb(void *client,unsigned msg,void *buf,unsigned len,void *ctx) {
    (void)client;(void)ctx;
    if(msg!=0x22||!buf||!len||len>sizeof(pdc_ind)) return;
    pthread_mutex_lock(&pdc_mutex);
    if(!pdc_ind_len) {memcpy(pdc_ind,buf,len);pdc_ind_len=len;}
    pthread_mutex_unlock(&pdc_mutex);
}
static int pdc_selected(void *svc,get_any_fn any,init_fn init,raw_fn raw,release_fn release,unsigned type) {
    uint64_t info[32]={0};void *client=NULL;
    unsigned char req[]={1,4,0,0,0,0,0,0x10,4,0,0,0,0,0};
    unsigned char resp[1024]={0},ind[1024]={0};
    unsigned n=0,in=0,token=71+type;
    req[3]=(unsigned char)type; req[10]=(unsigned char)token;
    printf("\nPDC GET SELECTED CONFIG %s (0x0022)\n",type?"SOFTWARE":"PLATFORM");
    if(!svc){puts("PDC SERVICE OBJECT NOT AVAILABLE");return 1;}
    int rc=any(svc,info);printf("GET SERVICE: %d\n",rc);if(rc)return 1;
    pthread_mutex_lock(&pdc_mutex);pdc_ind_len=0;pthread_mutex_unlock(&pdc_mutex);
    rc=init(info,svc,pdc_cb,NULL,NULL,&client);
    printf("CLIENT INIT: %d\n",rc);if(rc||!client)return 1;
    rc=raw(client,0x22,req,sizeof(req),resp,sizeof(resp),&n,5000);
    printf("TRANSPORT: %d RESPONSE LENGTH: %u\n",rc,n);
    if(rc||n>sizeof(resp)||parse(resp,n,0,0x22)) {release(client);return 1;}
    for(unsigned i=0;i<15;i++){
        pthread_mutex_lock(&pdc_mutex);in=pdc_ind_len;if(in)memcpy(ind,pdc_ind,in);pthread_mutex_unlock(&pdc_mutex);
        if(in)break;
        sleep(1);
    }
    printf("CLIENT RELEASE: %d\n",release(client));
    if(!in){puts("PDC INDICATION TIMEOUT");return 1;}
    unsigned off=0,result=65535,seen=0,token_ok=0;
    const unsigned char *active=NULL,*pending=NULL;unsigned al=0,pl=0;
    while(off<in) {
        if(in-off<3)return 1;
        unsigned t=ind[off],l=u16(ind+off+1);off+=3;
        if(l>in-off)return 1;
        const unsigned char *p=ind+off;
        printf("IND TLV 0x%02X LEN %u:",t,l);
        for(unsigned j=0;j<l;j++)printf(" %02X",p[j]);
        puts("");
        if(t==1&&l==2){result=u16(p);seen++;}
        if(t==0x10&&l==4&&p[0]==token&&!p[1]&&!p[2]&&!p[3])token_ok=1;
        if(t==0x11&&l>=1&&l==1u+p[0]){active=p+1;al=p[0];}
        if(t==0x12&&l>=1&&l==1u+p[0]){pending=p+1;pl=p[0];}
        off+=l;
    }
    printf("PDC INDICATION RESULT=%u TOKEN_MATCH=%u\n",result,token_ok);
    if(seen!=1||result||!token_ok)return 1;
    const unsigned char *ids[]={active,pending};unsigned lens[]={al,pl};
    for(unsigned k=0;k<2;k++){
        printf("%s ID: ",k?"PENDING":"ACTIVE");
        if(!ids[k]||!lens[k])puts("(none returned)");
        else {for(unsigned j=0;j<lens[k];j++)putchar(ids[k][j]>=32&&ids[k][j]<=126?ids[k][j]:'.');puts("");}
    }
    return 0;
}

int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    alarm(240);
    puts("MF601SLT QMI PROBE v7 - DEFAULT READ ONLY");
    void *services=dlopen("/system/vendor/lib/libqmiservices.so",RTLD_NOW);
    if(!services){printf("LOAD SERVICES: %s\n",dlerror());return 2;}
    void *cci=dlopen("/system/vendor/lib/libqmi_cci.so",RTLD_NOW);
    if(!cci){printf("LOAD CCI: %s\n",dlerror());return 2;}
    service_fn dms=(service_fn)dlsym(services,"dms_get_service_object_internal_v01");
    service_fn nas=(service_fn)dlsym(services,"nas_get_service_object_internal_v01");
    get_any_fn any=(get_any_fn)dlsym(cci,"qmi_client_get_any_service");
    init_fn init=(init_fn)dlsym(cci,"qmi_client_init");
    raw_fn raw=(raw_fn)dlsym(cci,"qmi_client_send_raw_msg_sync");
    release_fn release=(release_fn)dlsym(cci,"qmi_client_release");
    if(!dms||!nas||!any||!init||!raw||!release){puts("MISSING QMI EXPORT");return 2;}
    void *ns=nas(1,0x72,6);
    if(argc>2) {puts("Usage: qmi_probe [--scan | --scan-lte | --lte-temporary | --restore-3g4g | --select-win | --select-volna | --auto-network | --band-b1 | --band-b3 | --band-b5 | --test-b8 | --restore-bands | --pdc-selected]");return 2;}
    if(argc==2) {
        if(!strcmp(argv[1],"--pdc-selected")) {
            service_fn pdc=(service_fn)dlsym(services,"pdc_get_service_object_internal_v01");
            if(!pdc){puts("PDC EXPORT NOT AVAILABLE");return 1;}
            void *ps=pdc(1,6,6);
            int a=pdc_selected(ps,any,init,raw,release,0);
            int b=pdc_selected(ps,any,init,raw,release,1);
            puts("END - PDC query only");return a||b;
        }
        if(!strcmp(argv[1],"--band-b1")||!strcmp(argv[1],"--band-b3")||
           !strcmp(argv[1],"--band-b5")||!strcmp(argv[1],"--test-b8")||!strcmp(argv[1],"--restore-bands")) {
            const uint64_t factory=0x95ULL;
            int restore=!strcmp(argv[1],"--restore-bands");
            int test_b8=!strcmp(argv[1],"--test-b8");
            uint64_t target=restore?factory:test_b8?0x80ULL:!strcmp(argv[1],"--band-b1")?1ULL:!strcmp(argv[1],"--band-b3")?4ULL:16ULL;
            if(query(dms(1,0x24,6),any,init,raw,release,0x0045,1,"DMS CHECK CAPABILITY",NULL,0,5000)) return 1;
            if(query(ns,any,init,raw,release,0x0034,0,"NAS CHECK CURRENT PREFERENCE",NULL,0,5000)) return 1;
            if((reported_preference&~factory)||(target&~factory)||(!restore&&!test_b8&&(target&~reported_capability))) {
                puts("REFUSED: unsupported target or unexpected existing mask");return 1;
            }
            if(test_b8) puts("B8 experiment: factory mask includes B8, but DMS may not report support. Restore with --restore-bands. No new bands added.");
            if(reported_preference==target) {puts("BAND MASK ALREADY SET");return 0;}
            unsigned char req[]={0x15,8,0,0,0,0,0,0,0,0,0,0x17,1,0,0};
            for(unsigned i=0;i<8;i++) req[3+i]=(unsigned char)(target>>(8*i));
            puts("Temporary LTE band preference; service may be interrupted. No direct NV write.");
            int rc=query(ns,any,init,raw,release,0x0033,0,"NAS SET TEMPORARY BANDS",req,sizeof(req),15000);
            if(rc) return rc;
            if(query(ns,any,init,raw,release,0x0034,0,"NAS VERIFY BAND PREFERENCE",NULL,0,5000))return 1;
            if(reported_preference!=target) {puts("REQUESTED MASK NOT APPLIED; use --restore-bands");return 1;}
            puts("BAND MASK VERIFIED");return 0;
        }
        if(!strcmp(argv[1],"--scan")||!strcmp(argv[1],"--scan-lte")) {
            unsigned char req[]={0x10,1,0,4};
            unsigned len=!strcmp(argv[1],"--scan-lte")?sizeof(req):0;
            puts("Network scan may temporarily interrupt service; no preference changes.");
            return query(ns,any,init,raw,release,0x0021,0,"NAS NETWORK SCAN",req,len,180000);
        }
        if(!strcmp(argv[1],"--select-win")||!strcmp(argv[1],"--select-volna")||!strcmp(argv[1],"--auto-network")) {
            unsigned char req[]={0x16,5,0,1,250,0,32,0,0x17,1,0,0};
            if(!strcmp(argv[1],"--select-volna")) req[6]=60;
            if(!strcmp(argv[1],"--auto-network")) {req[3]=0;req[4]=0;req[6]=0;}
            puts("Temporary network preference only. Operator authorization is unchanged.");
            int rc=query(ns,any,init,raw,release,0x0033,0,"NAS SET NETWORK PREFERENCE",req,sizeof(req),30000);
            if(rc)return rc;
            return query(ns,any,init,raw,release,0x0034,0,"NAS VERIFY NETWORK PREFERENCE",NULL,0,5000);
        }
        if(!strcmp(argv[1],"--lte-temporary")||!strcmp(argv[1],"--restore-3g4g")) {
            unsigned char req[]={0x11,2,0,0x10,0,0x17,1,0,0};
            if(!strcmp(argv[1],"--restore-3g4g")) req[3]=0x18;
            puts("Explicit temporary RAT preference change; no band mask or DIAG NV write.");
            int rc=query(ns,any,init,raw,release,0x0033,0,"NAS SET TEMPORARY RAT",req,sizeof(req),15000);
            if(rc)return rc;
            return query(ns,any,init,raw,release,0x0034,0,"NAS VERIFY RAT PREFERENCE",NULL,0,5000);
        }
        puts("Unknown option");return 2;
    }
    int a=query(dms(1,0x24,6),any,init,raw,release,0x0045,1,"DMS GET BAND CAPABILITIES",NULL,0,5000);
    int b=query(nas(1,0x72,6),any,init,raw,release,0x0034,0,"NAS GET SYSTEM SELECTION PREFERENCE",NULL,0,5000);
    int c=query(ns,any,init,raw,release,0x0024,0,"NAS GET SERVING SYSTEM",NULL,0,5000);
    int d=query(ns,any,init,raw,release,0x0031,0,"NAS GET RF BAND INFORMATION",NULL,0,5000);
    int e=query(ns,any,init,raw,release,0x004F,0,"NAS GET SIGNAL INFO",NULL,0,5000);
    int f=query(ns,any,init,raw,release,0x004D,0,"NAS GET SYSTEM INFO",NULL,0,5000);
    int g=query(ns,any,init,raw,release,0x0043,0,"NAS GET CELL LOCATION INFO",NULL,0,5000);
    puts("END - no NV writes");
    return a||b||c||d||e||f||g;
}
