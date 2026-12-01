// V2 CRE preparation consumes the numeric cache from the shared CSV scan.
#include "shared_format.h"
#include "event_cache_crc.h"
#include "csv_output.h"
// Fast-path contract: unquoted event records and canonical uint32 node/edge IDs.
// Unsupported input is rejected before any final output files are published.
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <omp.h>
#include <parallel/algorithm>
namespace fs=std::filesystem;
using Clock=std::chrono::steady_clock;
using SV=std::string_view;
static double elapsed(Clock::time_point s){return std::chrono::duration<double>(Clock::now()-s).count();}
static void log(const std::string&s){std::cerr<<s<<std::endl;}
static const std::array<std::string,23> BASE={"READ","WRITE","OPEN","RECVFROM","RECVMSG","SENDTO","SENDMSG","EXECUTE","CLONE","FORK","MMAP_LOAD","CONNECT","ACCEPT","CREATE_OBJECT","RENAME","LINK","UNLINK","TRUNCATE","MODIFY_FILE_ATTRIBUTES","CHANGE_PRINCIPAL","MODIFY_PROCESS","SIGNAL","DEFAULT"};
static std::string name(int t){return t>=23?"HM_"+BASE[t-23]:BASE[t];}
static bool is_default(int t){return t%23==22;}
static std::string trim(SV s){size_t a=0,b=s.size();while(a<b && (unsigned char)s[a]<=32)++a;while(b>a&&(unsigned char)s[b-1]<=32)--b;return std::string(s.substr(a,b-a));}
static uint64_t number(SV s,const char*what,bool canonical=false){
 if(s.empty() || (canonical&&s.size()>1&&s.front()=='0'))throw std::runtime_error(std::string("Noncanonical/empty ")+what);
 uint64_t n=0;auto r=std::from_chars(s.data(),s.data()+s.size(),n);
 if(r.ec!=std::errc() || r.ptr!=s.data()+s.size())throw std::runtime_error(std::string("Invalid unsigned ")+what+": "+std::string(s));return n;
}
static uint32_t u32(SV s,const char*what){uint64_t n=number(s,what,true);if(n>UINT32_MAX)throw std::runtime_error(std::string(what)+" exceeds uint32 fast-path limit");return uint32_t(n);}
static uint64_t lexical_uid(SV s){uint64_t n=0;for(char c:s)n=(n<<4)+uint64_t(c-'0'+1);return n<<(4*(10-s.size()));}
static uint64_t hash_uuid(SV s){
 uint64_t h=0x9e3779b97f4a7c15ULL ^ s.size();size_t i=0;
 for(;i+8<=s.size();i+=8){uint64_t q;memcpy(&q,s.data()+i,8);q^=q>>30;q*=0xbf58476d1ce4e5b9ULL;q^=q>>27;q*=0x94d049bb133111ebULL;h^=q+(h<<6)+(h>>2);}
 uint64_t q=0;memcpy(&q,s.data()+i,s.size()-i);h^=q+0x517cc1b727220a95ULL+(h<<6)+(h>>2);return h;
}
struct MappedFile{
 int fd=-1;const char*data=nullptr;size_t size=0;
 explicit MappedFile(const std::string&p){fd=open(p.c_str(),O_RDONLY);if(fd<0)throw std::runtime_error("Cannot open "+p);struct stat st;if(fstat(fd,&st))throw std::runtime_error("fstat failed");size=st.st_size;if(size){auto v=mmap(nullptr,size,PROT_READ,MAP_PRIVATE,fd,0);if(v==MAP_FAILED)throw std::runtime_error("mmap failed");data=(const char*)v;madvise((void*)data,size,MADV_SEQUENTIAL);}}
 ~MappedFile(){if(data)munmap((void*)data,size);if(fd>=0)close(fd);}
 MappedFile(const MappedFile&)=delete;
};
static std::pair<SV,size_t> line_at(const MappedFile&m,size_t p){if(p>=m.size)return {{},m.size};const char*e=(const char*)memchr(m.data+p,'\n',m.size-p);size_t end=e?size_t(e-m.data):m.size;size_t clean=end;if(clean>p&&m.data[clean-1]=='\r')--clean;return {SV(m.data+p,clean-p),e?end+1:end};}
static size_t align_line(const MappedFile&m,size_t p){if(p==0||p>=m.size)return std::min(p,m.size);if(m.data[p-1]=='\n')return p;const char*e=(const char*)memchr(m.data+p,'\n',m.size-p);return e?size_t(e-m.data)+1:m.size;}
struct Fields{std::array<SV,64> v;size_t n=0;};
static Fields fields(SV line){
 if(memchr(line.data(),'"',line.size()))throw std::runtime_error("Quoted/multiline CSV is outside the native event fast-path; use reference fallback");
 Fields out;size_t p=0;while(true){if(out.n==out.v.size())throw std::runtime_error("Too many CSV fields");const char*e=(const char*)memchr(line.data()+p,',',line.size()-p);size_t z=e?size_t(e-line.data()):line.size();out.v[out.n++]=line.substr(p,z-p);if(!e)break;p=z+1;}return out;
}
static int col(const Fields&h,SV n,bool optional=false){for(size_t i=0;i<h.n;++i)if(h.v[i]==n)return int(i);if(optional)return -1;throw std::runtime_error("Missing column "+std::string(n));}
struct Schema{
 std::vector<std::string> headers;std::vector<int> base,known;int src,dst,type,op,ts,uid,uuid,host=-1;bool trace_fast=false;
 explicit Schema(const Fields&h){
 for(size_t i=0;i<h.n;++i)headers.emplace_back(h.v[i]);
 src=-1;dst=-1;for(size_t i=0;i<h.n;++i){if(h.v[i].rfind(":START_ID(",0)==0)src=i;if(h.v[i].rfind(":END_ID(",0)==0)dst=i;}
 if(src<0||dst<0)throw std::runtime_error("Missing START_ID/END_ID");
 type=col(h,":TYPE");op=col(h,"operation");ts=col(h,"timestamp_rec:long");uid=col(h,"_id:long");uuid=col(h,"event_uuid");host=col(h,"bucketHost:string",true);
 for(size_t i=0;i<h.n;++i){auto s=h.v[i];if(s=="bucketHost:string"||s=="tsDayBucket:string"||s=="tsHourBucket:string"||s=="tsBucket:string"||s=="tsBucketStartNs:long"||s=="tsBucketEndNs:long"||s=="tsBucketSize:string")continue;base.push_back(i);if(int(i)!=op)known.push_back(i);}
 trace_fast=(h.n==11&&src==0&&dst==1&&type==2&&op==5&&uuid==8&&ts==9&&uid==10&&host<0&&base.size()==11);
 }
 std::string header(int t,bool rep)const{std::string out;for(int i:(is_default(t)?base:known)){if(!out.empty())out+=',';out+=headers[i];}out+=",bucketHost:string";if(rep)out+=",mints:long,maxts:long";out+='\n';return out;}
};
static uint8_t rel_type(SV value){
 std::string s=trim(value);for(char&c:s)if(c>='a'&&c<='z')c-=32;
 for(auto p:{SV("HM_EVENT_"),SV("EVENT_"),SV("HM_")})if(s.rfind(p,0)==0){s.erase(0,p.size());break;}
 if(s=="MMAP"||s=="LOAD"||s=="MMAP/LOAD")return 10;
 for(unsigned i=0;i<22;++i)if(s==BASE[i])return uint8_t(i);return 22;
}
struct HeatKey{uint32_t src,dst;uint64_t ts;std::string uuid,op;uint32_t uid;};
struct Heatmap{
 std::vector<HeatKey> keys;std::unordered_map<uint32_t,uint32_t> by_uid;std::unordered_multimap<uint64_t,uint32_t> hashes;std::vector<uint64_t> matched;uint64_t rows=0,duplicates=0;
 explicit Heatmap(const std::string&p){
 if(p.empty())return;MappedFile m(p);auto head=line_at(m,0);Fields h=fields(head.first);int src=col(h,"src_node_id"),dst=col(h,"dst_node_id"),ts=col(h,"timestamp_rec"),uuid=col(h,"event_uuid"),op=col(h,"operation"),event_key=col(h,"event_key");
 hashes.reserve(std::max<size_t>(1024,m.size/180));size_t pos=head.second;
 while(pos<m.size){auto l=line_at(m,pos);pos=l.second;if(l.first.empty())throw std::runtime_error("Blank heatmap CSV record");Fields f=fields(l.first);if(f.n!=h.n)throw std::runtime_error("Malformed heatmap record");
 uint32_t a=u32(f.v[src],"heatmap source"),b=u32(f.v[dst],"heatmap destination");uint64_t t=number(f.v[ts],"heatmap timestamp");if(f.v[src]!=std::to_string(a)||f.v[dst]!=std::to_string(b)||f.v[ts]!=std::to_string(t))throw std::runtime_error("Noncanonical heatmap key numeric text");
 SV ek=f.v[event_key];size_t last=ek.rfind('|');if(last==SV::npos||last==0)throw std::runtime_error("RHG event_key lacks original event ID");size_t previous=ek.rfind('|',last-1),first=ek.find('|');if(previous==SV::npos||first==SV::npos||previous<=first)throw std::runtime_error("Malformed RHG event_key");
 uint32_t original_uid=u32(ek.substr(previous+1,last-previous-1),"RHG original event ID");if(ek.substr(first+1,previous-first-1)!=f.v[uuid])throw std::runtime_error("RHG UUID disagrees with event_key");number(ek.substr(last+1),"RHG pair ordinal",true);
 uint64_t hv=hash_uuid(f.v[uuid]);auto rr=hashes.equal_range(hv);bool dup=false;for(auto it=rr.first;it!=rr.second;++it){const auto&k=keys[it->second];if(k.src==a&&k.dst==b&&k.ts==t&&k.uuid==f.v[uuid]&&k.op==f.v[op]){if(k.uid!=original_uid)throw std::runtime_error("Conflicting original event IDs for one heatmap key");dup=true;break;}}
 ++rows;if(dup){++duplicates;continue;}uint32_t id=keys.size();keys.push_back({a,b,t,std::string(f.v[uuid]),std::string(f.v[op]),original_uid});hashes.emplace(hv,id);
 if(!by_uid.emplace(original_uid,id).second)throw std::runtime_error("One original event ID maps to conflicting RHG keys");
 }
 matched.resize(keys.size(),0);log("HEATMAP unique="+std::to_string(keys.size())+" duplicates="+std::to_string(duplicates));
 }
 int find(uint32_t src,uint32_t dst,uint64_t ts,SV uuid,SV op)const{if(keys.empty())return -1;auto rr=hashes.equal_range(hash_uuid(uuid));for(auto it=rr.first;it!=rr.second;++it){const auto&k=keys[it->second];if(k.src==src&&k.dst==dst&&k.ts==ts&&k.uuid==uuid&&k.op==op)return it->second;}return -1;}
};
using Edge=provmesh_v2::RawEdge;
static_assert(sizeof(Edge)==32);
struct CacheFile {std::string path;uint64_t rows;};
struct RawManifest {
 std::map<std::string,std::string> values;std::vector<CacheFile> files;
 explicit RawManifest(const fs::path&work,const std::string&events,bool numeric_required=true){
  std::ifstream input(work/"raw_manifest.tsv");if(!input)throw std::runtime_error("Cannot read shared raw manifest");std::string line;
  while(std::getline(input,line)){std::vector<std::string>parts;size_t start=0;for(size_t i=0;i<=line.size();++i)if(i==line.size()||line[i]=='\t'){parts.push_back(line.substr(start,i-start));start=i+1;}
   if(parts.empty())continue;if(parts[0]=="raw_file"){if(parts.size()!=3)throw std::runtime_error("Malformed raw_file manifest entry");files.push_back({parts[1],number(parts[2],"cache row count",true)});}
   else{if(parts.size()!=2||!values.emplace(parts[0],parts[1]).second)throw std::runtime_error("Malformed/duplicate manifest property");}}
  if(values["format_version"]!="2")throw std::runtime_error("Unsupported raw cache version");
  for(auto key:{"source_path","source_size","source_mtime_ns","raw_rows","max_node","max_uid","threads"})if(!values.count(key))throw std::runtime_error(std::string("Missing raw manifest property ")+key);
  struct stat current{};if(stat(events.c_str(),&current))throw std::runtime_error("Cannot stat raw source");uint64_t ns=uint64_t(current.st_mtim.tv_sec)*1000000000ULL+current.st_mtim.tv_nsec;
  if(!fs::equivalent(values["source_path"],events)||uint64_t(current.st_size)!=get("source_size")||ns!=get("source_mtime_ns"))throw std::runtime_error("Shared cache source provenance mismatch");
  if(files.size()!=get("threads")||files.empty())throw std::runtime_error("Raw cache thread count mismatch");
  if(numeric_required){uint64_t rows=0;for(const auto&f:files){rows+=f.rows;struct stat st{};if(stat(f.path.c_str(),&st)||uint64_t(st.st_size)!=f.rows*sizeof(Edge))throw std::runtime_error("Raw cache size mismatch: "+f.path);}
  if(rows!=get("raw_rows"))throw std::runtime_error("Raw cache row total mismatch");}
 }
 uint64_t get(const char*key)const{auto found=values.find(key);if(found==values.end())throw std::runtime_error("Missing raw cache property");return number(found->second,key,true);}
 void release_inherited_cache_fds()const{
  std::vector<int>closed;
  for(const auto&f:files){const std::string prefix="/proc/self/fd/";if(f.path.rfind(prefix,0)!=0)continue;uint64_t n=number(SV(f.path).substr(prefix.size()),"cache FD",true);if(n<3||n>INT32_MAX)throw std::runtime_error("Invalid cache FD");int fd=int(n);if(std::find(closed.begin(),closed.end(),fd)==closed.end()){close(fd);closed.push_back(fd);}}
 }
};

// The only mutable input here is a confirmed anonymous memfd created by the
// driver. Original CSVs are opened read-only and are never punched or truncated.
struct EventBytes {
 bool enabled=false;int fd=-1,inherited=-1;std::string path,checksums;uint64_t size=0,released=0;
 EventBytes(const RawManifest&manifest,const std::string&events):path(events){
  auto found=manifest.values.find("event_cache_mode");if(found==manifest.values.end()||found->second=="off")return;
  if(found->second!="memfd")throw std::runtime_error("Unsupported event cache mode");
  const auto p=manifest.values.find("event_cache_path"),check=manifest.values.find("event_cache_checksums");
  if(p==manifest.values.end()||check==manifest.values.end())throw std::runtime_error("Incomplete event cache manifest");
  path=p->second;checksums=check->second;const std::string prefix="/proc/self/fd/";
  if(path.rfind(prefix,0)!=0)throw std::runtime_error("Event cache must be an inherited memfd");
  uint64_t n=number(SV(path).substr(prefix.size()),"event cache FD",true);
  if(n<3||n>INT32_MAX)throw std::runtime_error("Invalid event cache FD");inherited=int(n);
  for(const auto&file:manifest.files)if(file.path==path)throw std::runtime_error("Event and numeric cache FDs must differ");
  struct stat source{},cache{};
  if(stat(events.c_str(),&source)||fstat(inherited,&cache)||fcntl(inherited,F_GET_SEALS)<0||!S_ISREG(cache.st_mode)||
     (source.st_dev==cache.st_dev&&source.st_ino==cache.st_ino))throw std::runtime_error("Unsafe/non-memfd event cache");
  size=manifest.get("event_cache_size");
  if(size!=manifest.get("source_size")||uint64_t(cache.st_size)!=size)throw std::runtime_error("Event cache size mismatch");
  fd=open(path.c_str(),O_RDWR|O_CLOEXEC);if(fd<0)throw std::runtime_error("Cannot open event memfd read-write");
  enabled=true;
 }
 ~EventBytes(){if(fd>=0)close(fd);}
 EventBytes(const EventBytes&)=delete;
 void close_inherited(){if(enabled&&inherited>=0){close(inherited);inherited=-1;}}
 void verify(const MappedFile&m)const{
  if(!enabled)return;
  struct Block{uint64_t offset,length;uint32_t crc;};std::vector<Block>blocks;
  std::ifstream file(checksums);if(!file)throw std::runtime_error("Cannot read event cache checksums");
  uint64_t covered=0;std::string line;
  while(std::getline(file,line)){
   uint64_t offset,length,crc;std::string extra;std::istringstream row(line);
   if(!(row>>offset>>length>>crc)||(row>>extra)||!length||offset!=covered||offset>size||length>size-offset||crc>UINT32_MAX)
    throw std::runtime_error("Invalid event cache checksum coverage");
   blocks.push_back({offset,length,uint32_t(crc)});covered+=length;
  }
  if(!file.eof()||covered!=size)throw std::runtime_error("Incomplete event cache checksum coverage");
  std::atomic<bool>bad{false};
  #pragma omp parallel for schedule(dynamic,1)
  for(size_t i=0;i<blocks.size();++i){const auto&b=blocks[i];if(event_cache_crc32c(m.data+b.offset,b.length)!=b.crc)bad=true;}
  if(bad)throw std::runtime_error("Event cache checksum mismatch");
 }
 void release_prefix(uint64_t position){
  if(!enabled)return;const uint64_t page=uint64_t(sysconf(_SC_PAGESIZE));uint64_t end=position/page*page;
  if(end<=released)return;
  if(end>size)throw std::runtime_error("Event cache release exceeds size");
  if(fallocate(fd,FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE,off_t(released),off_t(end-released)))
   throw std::runtime_error("Event memfd page release failed");
  released=end;
 }
};

struct Endpoint{int64_t ts;uint32_t uid;uint32_t pad=0;};
struct EdgeLess{bool operator()(const Edge&a,const Edge&b)const{if(a.type!=b.type)return a.type<b.type;if(a.src!=b.src)return a.src<b.src;if(a.dst!=b.dst)return a.dst<b.dst;if(a.ts!=b.ts)return a.ts<b.ts;return a.lex<b.lex;}};
struct EndpointIndex{
 uint64_t nodes=0;std::vector<uint64_t> offsets;std::vector<Endpoint> data;
 bool has(uint8_t fam,uint32_t node,int64_t lo,int64_t hi,bool self,uint32_t a,uint32_t b)const{
 uint64_t k=uint64_t(fam)*nodes+node,l=offsets[k],r=offsets[k+1];if(l==r)return false;
 auto begin=data.begin()+l,end=data.begin()+r;auto it=std::lower_bound(begin,end,lo,[](const Endpoint&e,int64_t t){return e.ts<t;});
 if(!self)return it!=end&&it->ts<=hi;for(;it!=end&&it->ts<=hi;++it)if(it->uid!=a&&it->uid!=b)return true;return false;
 }
};
struct Stats{uint64_t input=0,reps=0,residual=0,max_group=0;};
static std::string json_string(const std::string&s){std::string v="\"";for(unsigned char c:s){if(c=='"'||c=='\\'){v+='\\';v+=char(c);}else if(c=='\n')v+="\\n";else if(c=='\r')v+="\\r";else if(c=='\t')v+="\\t";else if(c<32)v+='?';else v+=char(c);}return v+'"';}
static void append_num(std::string&o,int64_t n){char buf[32];auto r=std::to_chars(buf,buf+32,n);o.append(buf,r.ptr-buf);}
static void append_row(std::string&out,const Schema&s,const Fields&f,SV line,int type,bool rep,int64_t maxts,const std::string&host){
 const std::string ty=name(type)+(rep?"_CPR":"");
 if(s.trace_fast){
  out.append(line.data(),f.v[s.type].data()-line.data());out+=ty;
  if(is_default(type))out.append(f.v[s.type].data()+f.v[s.type].size(),line.data()+line.size()-(f.v[s.type].data()+f.v[s.type].size()));
  else{
   const char*a=f.v[s.type].data()+f.v[s.type].size();const char*b=f.v[s.op].data();out.append(a,b-a);
   const char*c=f.v[s.op].data()+f.v[s.op].size()+1;out.append(c,line.data()+line.size()-c);
  }
 }else{
  bool first=true;for(int i:(is_default(type)?s.base:s.known)){if(!first)out+=',';first=false;if(i==s.type)out+=ty;else out+=f.v[i];}
 }
 out+=',';out+=(s.host>=0?f.v[s.host]:SV(host));
 if(rep){out+=',';append_num(out,int64_t(number(f.v[s.ts],"timestamp")));out+=',';append_num(out,maxts);}out+='\n';
}
static void append_cre_metadata(std::string& out,uint32_t uid,SV uuid,SV operation){
 const uint32_t header[3]={uid,uint32_t(uuid.size()),uint32_t(operation.size())};
 out.append(reinterpret_cast<const char*>(header),sizeof(header));out.append(uuid.data(),uuid.size());out.append(operation.data(),operation.size());
}
static int tag_cre_ids(const std::map<std::string,std::string>&opt){
 auto started=Clock::now();std::unordered_set<uint32_t>selected;
 {std::ifstream input(opt.at("--tag-cre-ids"));uint32_t uid;while(input>>uid)selected.insert(uid);}
 const fs::path outdir=opt.at("--out-dir");
 const bool direct=opt.count("--output-mode")&&opt.at("--output-mode")=="direct";
 const size_t capacity=opt.count("--output-buffer-bytes")?size_t(number(opt.at("--output-buffer-bytes"),"output buffer bytes",true)):4ULL*1024*1024;
 uint64_t tagged=0;
 for(int type=0;type<23;++type){
  const std::string filename=name(type)+(is_default(type)?".csv":"_CPR.csv");
  MappedFile source((outdir/filename).string());auto head=line_at(source,0);Fields header=fields(head.first);
  const int uid=col(header,"_id:long"),label=col(header,":TYPE");
  const fs::path final=outdir/("HM_"+filename),temporary=final.string()+".native.tmp";
  CsvOutput output(temporary,direct,capacity);output.write(head.first.data(),head.first.size());output.write("\n",1);
  size_t position=head.second;
  while(position<source.size){
   auto record=line_at(source,position);position=record.second;Fields row=fields(record.first);
   if(!selected.count(uint32_t(number(row.v[uid],"CRE identifier",true))))continue;
   const char*label_start=row.v[label].data();
   output.write(record.first.data(),size_t(label_start-record.first.data()));output.write("HM_",3);
   output.write(label_start,size_t(record.first.data()+record.first.size()-label_start));output.write("\n",1);++tagged;
  }
  output.finish();fs::rename(temporary,final);
 }
 log("CRE_TAG_COMPLETE seconds="+std::to_string(elapsed(started))+" selected_edges="+std::to_string(tagged));return 0;
}
static void write_phase_report(const fs::path&path,const std::string&events,const std::string&implementation,
 int threads,uint64_t raw_rows,uint64_t encoded_rows,uint32_t max_node,uint32_t max_uid,uint64_t estimated,
 const EventBytes&event_bytes,const std::string&output_mode,uint64_t output_buffer_bytes,
 const std::map<std::string,double>&timings,const std::array<Stats,46>&stats,uint64_t selected){
 std::ofstream out(path);out.exceptions(std::ios::badbit|std::ios::failbit);out<<std::setprecision(12)
  <<"{\n  \"status\": \"ok\",\n  \"implementation\": "<<json_string(implementation)
  <<",\n  \"events\": "<<json_string(events)<<",\n  \"threads\": "<<threads
  <<",\n  \"raw_event_rows\": "<<raw_rows<<",\n  \"encoded_rows\": "<<encoded_rows
  <<",\n  \"max_node\": "<<max_node<<",\n  \"max_uid\": "<<max_uid
  <<",\n  \"selected_cre_edges\": "<<selected<<",\n  \"heatmap_keys_matched\": "<<selected
  <<",\n  \"duplicate_heatmap_edge_count\": 0,\n  \"estimated_working_memory_bytes\": "<<estimated
  <<",\n  \"event_cache_mode\": "<<json_string(event_bytes.enabled?"memfd":"off")
  <<",\n  \"event_cache_released_bytes\": "<<event_bytes.released
  <<",\n  \"output_mode\": "<<json_string(output_mode)<<",\n  \"output_buffer_bytes\": "<<output_buffer_bytes
  <<",\n  \"stage_timings\": {";
 bool first=true;for(const auto&item:timings){if(!first)out<<',';first=false;out<<json_string(item.first)<<':'<<item.second;}
 out<<"},\n  \"per_type\": {";
 for(int type=0;type<46;++type){if(type)out<<',';const auto&s=stats[type];out<<'\n'<<json_string(name(type))
  <<": {\"input_rows\":"<<s.input<<",\"cpr_rows\":"<<s.reps<<",\"residual_rows\":"<<s.residual
  <<",\"groups\":"<<s.reps<<",\"max_group_size\":"<<s.max_group<<'}';}
 out<<"\n  }\n}\n";out.close();
}

static int write_prepared(const std::map<std::string,std::string>&opt){
 const std::string events=opt.at("--events"),outdir=opt.at("--out-dir");
 const fs::path work=opt.at("--shared-work");
 const std::string host=opt.count("--host")?opt.at("--host"):"trace_e3";
 const int threads=opt.count("--threads")?std::stoi(opt.at("--threads")):16;omp_set_num_threads(threads);
 const std::string output_mode=opt.count("--output-mode")?opt.at("--output-mode"):"buffered";
 const bool direct_output=output_mode=="direct";
 const uint64_t output_buffer_bytes=opt.count("--output-buffer-bytes")?number(opt.at("--output-buffer-bytes"),"output buffer bytes",true):4ULL*1024*1024;
 const bool release_event_pages=!opt.count("--event-cache-release")||opt.at("--event-cache-release")!="off";
 auto allstart=Clock::now(),stage=allstart;std::map<std::string,double>timings;
 RawManifest cache(work,events,false);EventBytes event_bytes(cache,events);
 MappedFile m(event_bytes.path);auto head=line_at(m,0);Fields hf=fields(head.first);Schema schema(hf);size_t data_start=head.second;
 event_bytes.close_inherited();event_bytes.verify(m);timings["event_cache_verify_seconds"]=elapsed(stage);stage=Clock::now();
 const uint64_t raw_rows=cache.get("raw_rows");
 const uint32_t max_node=uint32_t(cache.get("max_node")),max_uid=uint32_t(cache.get("max_uid"));
 constexpr int64_t NONE=INT64_MIN;
 std::vector<int64_t>reps(uint64_t(max_uid)+1,NONE);
 MappedFile hot(opt.at("--selected-cre-bits"));const auto*bits=reinterpret_cast<const uint64_t*>(hot.data);size_t bit_words=hot.size/sizeof(uint64_t);
 auto selected=[&](uint32_t uid){return (uid>>6)<bit_words&&(bits[uid>>6]&(uint64_t(1)<<(uid&63)));};
 std::array<Stats,46>stats{};uint64_t selected_count=0;
 {
  MappedFile view((work/"cre_view.bin").string());const auto*groups=reinterpret_cast<const provmesh_v2::CausalEdge*>(view.data);
  const size_t count=view.size/sizeof(provmesh_v2::CausalEdge);
  for(size_t i=0;i<count;++i){const auto&e=groups[i];auto&base=stats[e.type];base.input+=e.count;
   if(!is_default(e.type)){reps[e.uid]=e.max_ts;++base.reps;base.max_group=std::max<uint64_t>(base.max_group,e.count);}
   if(selected(e.uid)){auto&hm=stats[e.type+23];++selected_count;++hm.input;
    if(!is_default(e.type)){++hm.reps;hm.max_group=std::max<uint64_t>(hm.max_group,e.count);}
   }
  }
 }
 for(auto&s:stats)s.residual=s.input-s.reps;
 timings["load_cre_selection_seconds"]=elapsed(stage);stage=Clock::now();
 log("CRE_WRITE_PREPARED_START raw="+std::to_string(raw_rows)+" hot_cre="+std::to_string(selected_count));
 fs::create_directories(outdir);
 std::array<std::array<std::unique_ptr<CsvOutput>,2>,46>files{};std::vector<std::pair<fs::path,fs::path>>publish;
 for(int type=0;type<46;++type)for(int rep=0;rep<2;++rep){if(rep&&is_default(type))continue;
  const fs::path final=fs::path(outdir)/(name(type)+(rep?"_CPR.csv":".csv")),temporary=final.string()+".native.tmp";
  files[type][rep]=std::make_unique<CsvOutput>(temporary,direct_output,size_t(output_buffer_bytes));
  auto header=schema.header(type,rep);files[type][rep]->write(header.data(),header.size());publish.push_back({temporary,final});
 }
 const size_t CHUNK=32*1024*1024;size_t position=data_start;uint64_t output_rows=0;size_t batchno=0;
 std::array<uint64_t,46>written_raw{},written_rep{};
 std::mutex error_mutex;std::string error;std::atomic<bool>failed{false};
 while(position<m.size){std::vector<std::pair<size_t,size_t>>chunks;
  for(int i=0;i<threads&&position<m.size;++i){size_t end=align_line(m,std::min(m.size,position+CHUNK));chunks.push_back({position,end});position=end;}
  struct Batch{std::array<std::array<std::string,2>,46>data;std::array<uint64_t,46>raw{},rep{};};
  std::vector<Batch>batch(chunks.size());failed=false;error.clear();
  #pragma omp parallel for schedule(static)
  for(size_t i=0;i<chunks.size();++i){try{size_t p=chunks[i].first;auto&b=batch[i];
   while(p<chunks[i].second){auto line=line_at(m,p);p=line.second;if(line.first.empty())continue;Fields f=fields(line.first);
    uint32_t uid=u32(f.v[schema.uid],"edge ID");uint8_t type=rel_type(f.v[schema.op]);
    int64_t maximum=is_default(type)?NONE:reps[uid];bool rep=maximum!=NONE;
    append_row(b.data[type][rep],schema,f,line.first,type,rep,maximum,host);
    if(rep)++b.rep[type];else ++b.raw[type];
    if(selected(uid)&&(rep||is_default(type))){const int hot_type=type+23;
     append_row(b.data[hot_type][rep],schema,f,line.first,hot_type,rep,maximum,host);
     if(rep)++b.rep[hot_type];else ++b.raw[hot_type];
    }
   }
  }catch(const std::exception&e){failed=true;std::lock_guard<std::mutex>lock(error_mutex);if(error.empty())error=e.what();}}
  if(failed)throw std::runtime_error(error);
  for(auto&b:batch)for(int type=0;type<46;++type){written_raw[type]+=b.raw[type];written_rep[type]+=b.rep[type];output_rows+=b.raw[type]+b.rep[type];
   for(int rep=0;rep<2;++rep){auto&text=b.data[type][rep];if(!text.empty())files[type][rep]->write(text.data(),text.size());}
  }
  if(event_bytes.enabled&&release_event_pages)event_bytes.release_prefix(position);
  if(++batchno%8==0)log("WRITE_PROGRESS bytes="+std::to_string(position)+" rows="+std::to_string(output_rows)+" seconds="+std::to_string(elapsed(stage)));
 }
 for(int type=0;type<46;++type){
  if(written_raw[type]!=stats[type].residual||written_rep[type]!=stats[type].reps)throw std::runtime_error("Output conservation failed for "+name(type));
  for(auto&file:files[type])if(file)file->finish();
 }
 for(const auto&item:publish)fs::rename(item.first,item.second);
 timings["rewrite_final_csv_seconds"]=elapsed(stage);timings["total_seconds"]=elapsed(allstart);
 const fs::path final=fs::path(outdir)/"cre_report.json",temporary=final.string()+".tmp";
 const uint64_t estimated=(uint64_t(max_uid)+1)*sizeof(int64_t)+hot.size;
 write_phase_report(temporary,events,"native_cpp_fused_cre_output",threads,raw_rows,raw_rows+selected_count,max_node,max_uid,estimated,event_bytes,output_mode,output_buffer_bytes,timings,stats,selected_count);
 fs::rename(temporary,final);
 log("CRE_WRITE_PREPARED_COMPLETE seconds="+std::to_string(timings["total_seconds"])+" rows="+std::to_string(output_rows));return 0;
}

int main(int argc,char**argv){
 try{
 std::map<std::string,std::string> opt;bool overwrite=false;
 for(int i=1;i<argc;++i){std::string a=argv[i];if(a=="--overwrite"){overwrite=true;continue;}if(a=="--prepare-only"||a=="--write-prepared"){opt[a]="1";continue;}if(i+1>=argc)throw std::runtime_error("Missing value for "+a);opt[a]=argv[++i];}
 if(opt.count("--tag-cre-ids"))return tag_cre_ids(opt);
 if(opt.count("--write-prepared"))return write_prepared(opt);
 const bool prepare_only=opt.count("--prepare-only");
 for(auto k:{"--events","--out-dir","--shared-work"})if(!opt.count(k))throw std::runtime_error(std::string("Required option ")+k);
 std::string events=opt["--events"],outdir=opt["--out-dir"],hm_path=opt["--heatmap-edges"],host=opt.count("--host")?opt["--host"]:"trace_e3";
 if(host.find_first_of(",\"\r\n")!=std::string::npos)throw std::runtime_error("Unsupported host text");int threads=opt.count("--threads")?std::stoi(opt["--threads"]):16;if(threads<1||threads>64)throw std::runtime_error("threads must be 1..64");omp_set_num_threads(threads);
 fs::create_directories(outdir);for(int t=0;t<46;++t){if(!overwrite&&(fs::exists(fs::path(outdir)/(name(t)+".csv"))||(!is_default(t)&&fs::exists(fs::path(outdir)/(name(t)+"_CPR.csv")))))throw std::runtime_error("Output exists; use a fresh output directory or --overwrite");}
 auto allstart=Clock::now(),stage=allstart;std::map<std::string,double> timings;
 Heatmap hm(hm_path);timings["load_heatmap_seconds"]=elapsed(stage);stage=Clock::now();
 RawManifest cache(opt["--shared-work"],events);EventBytes event_bytes(cache,events);
 MappedFile m(event_bytes.path);if(!m.size)throw std::runtime_error("Empty event file");auto head=line_at(m,0);Fields hf=fields(head.first);Schema schema(hf);size_t data_start=head.second;
 if(!schema.trace_fast)throw std::runtime_error("Shared scan cache requires the eleven-column TRACE schema");
 if(event_bytes.enabled){MappedFile original(events);if(line_at(original,0).first!=head.first)throw std::runtime_error("Event cache header disagrees with original source");}
 event_bytes.close_inherited();
 const std::string output_mode=opt.count("--output-mode")?opt["--output-mode"]:"buffered";
 if(output_mode!="buffered"&&output_mode!="direct")throw std::runtime_error("--output-mode must be buffered or direct");
 const bool direct_output=output_mode=="direct";
 const uint64_t output_buffer_bytes=opt.count("--output-buffer-bytes")?number(opt["--output-buffer-bytes"],"output buffer bytes",true):4ULL*1024*1024;
 if(output_buffer_bytes<4096||output_buffer_bytes>64ULL*1024*1024)throw std::runtime_error("Output buffer must be 4KiB..64MiB");
 const bool release_event_pages=!opt.count("--event-cache-release")||opt["--event-cache-release"]!="off";
 uint64_t raw_rows=cache.get("raw_rows"),total=raw_rows+hm.keys.size();
 uint32_t max_node=u32(cache.values["max_node"],"cached maximum node"),max_uid=u32(cache.values["max_uid"],"cached maximum UID");
 if(raw_rows&&uint64_t(max_uid)>raw_rows*8+1000000)throw std::runtime_error("Sparse edge-ID range exceeds dense-representative fast-path budget");
 uint64_t estimated=total*(sizeof(Edge)*2+sizeof(Endpoint)*2+1)+(uint64_t(max_node)+1)*4*8+(uint64_t(max_uid)+1)*16;
 if(estimated>uint64_t(65)*1024*1024*1024)throw std::runtime_error("Estimated memory exceeds 65GiB limit");
 std::vector<Edge>edges(total);std::vector<uint64_t>offsets(cache.files.size()+1,0);
 for(size_t i=0;i<cache.files.size();++i)offsets[i+1]=offsets[i]+cache.files[i].rows;
 std::vector<uint64_t> selected((uint64_t(max_uid)+64)/64,0);
 for(const auto&key:hm.keys){if(key.uid>max_uid)throw std::runtime_error("RHG event ID is outside source cache range");selected[key.uid>>6]|=uint64_t(1)<<(key.uid&63);}
 std::mutex err_mutex;std::string error;std::atomic<bool>failed{false};std::atomic<uint64_t> hm_position{raw_rows};
 log("CACHE_READ_START rows="+std::to_string(raw_rows)+" numeric_bytes="+std::to_string(raw_rows*sizeof(Edge)));
 #pragma omp parallel for schedule(dynamic,1)
 for(size_t worker=0;worker<cache.files.size();++worker){try{
  const auto&file=cache.files[worker];MappedFile input(file.path);
  const Edge*records=reinterpret_cast<const Edge*>(input.data);
  if(file.rows)std::copy(records,records+file.rows,edges.begin()+offsets[worker]);
  for(uint64_t i=0;i<file.rows;++i){const Edge&e=records[i];if(e.type>=23||e.src>max_node||e.dst>max_node||e.uid>max_uid||e.ts<0)throw std::runtime_error("Corrupt numeric edge cache");
   if(!(selected[e.uid>>6]&(uint64_t(1)<<(e.uid&63))))continue;
   auto found=hm.by_uid.find(e.uid);if(found==hm.by_uid.end())throw std::runtime_error("RHG UID lookup mismatch");const uint32_t h=found->second;const auto&key=hm.keys[h];
   if(e.src!=key.src||e.dst!=key.dst||uint64_t(e.ts)!=key.ts||e.type!=rel_type(key.op))throw std::runtime_error("RHG key disagrees with shared numeric source record");
   uint64_t expected=0,value=uint64_t(e.uid)+1;if(!__atomic_compare_exchange_n(&hm.matched[h],&expected,value,false,__ATOMIC_RELAXED,__ATOMIC_RELAXED))throw std::runtime_error("Duplicate original event UID in shared cache");
   Edge copy=e;copy.type+=23;uint64_t position=hm_position.fetch_add(1);if(position>=total)throw std::runtime_error("RHG cache output overflow");edges[position]=copy;
  }
 }catch(const std::exception&e){failed.store(true);std::lock_guard<std::mutex>lock(err_mutex);if(error.empty())error=e.what();}}
 if(failed)throw std::runtime_error(error);
 cache.release_inherited_cache_fds();std::vector<uint64_t>().swap(selected);
 if(hm_position!=total)throw std::runtime_error("Not all RHG UIDs were found in shared cache");
 std::vector<uint64_t> seen((uint64_t(max_uid)+64)/64,0),hm_bits(seen.size(),0);std::atomic<uint64_t>duplicates{0};
 #pragma omp parallel for schedule(static)
 for(uint64_t i=0;i<edges.size();++i){const Edge&e=edges[i];uint64_t bit=uint64_t(1)<<(e.uid&63);if(e.type<23){uint64_t previous=__atomic_fetch_or(&seen[e.uid>>6],bit,__ATOMIC_RELAXED);if(previous&bit)++duplicates;}else __atomic_fetch_or(&hm_bits[e.uid>>6],bit,__ATOMIC_RELAXED);}
 if(duplicates)throw std::runtime_error("Duplicate event edge IDs");std::vector<uint64_t>().swap(seen);
 uint64_t matched=0;for(auto v:hm.matched)if(v)++matched;if(matched!=hm.keys.size())throw std::runtime_error("Missing full EVENT matches for "+std::to_string(hm.keys.size()-matched)+" heatmap keys");
 timings["read_shared_cache_validate_seconds"]=elapsed(stage);stage=Clock::now();log("CACHE_READ_DONE raw="+std::to_string(raw_rows)+" encoded="+std::to_string(total)+" max_node="+std::to_string(max_node)+" max_uid="+std::to_string(max_uid));
 if(!prepare_only)event_bytes.verify(m);timings["event_cache_verify_seconds"]=elapsed(stage);stage=Clock::now();
 if(event_bytes.enabled&&!prepare_only)log("EVENT_CACHE_VERIFIED bytes="+std::to_string(event_bytes.size));
 // Endpoint indexes retain all raw EVENT/HM_EVENT types, including DEFAULT.
 EndpointIndex incoming,outgoing;incoming.nodes=outgoing.nodes=uint64_t(max_node)+1;uint64_t keys=incoming.nodes*2;
 incoming.offsets.assign(keys+1,0);outgoing.offsets.assign(keys+1,0);
 for(const Edge&e:edges){uint64_t fam=e.type/23;++incoming.offsets[fam*incoming.nodes+e.dst+1];++outgoing.offsets[fam*outgoing.nodes+e.src+1];}
 std::partial_sum(incoming.offsets.begin(),incoming.offsets.end(),incoming.offsets.begin());std::partial_sum(outgoing.offsets.begin(),outgoing.offsets.end(),outgoing.offsets.begin());
 incoming.data.resize(total);outgoing.data.resize(total);
 {std::vector<uint64_t>ic=incoming.offsets,oc=outgoing.offsets;for(const Edge&e:edges){uint64_t fam=e.type/23;incoming.data[ic[fam*incoming.nodes+e.dst]++]={e.ts,e.uid};outgoing.data[oc[fam*outgoing.nodes+e.src]++]={e.ts,e.uid};}}
 log("ENDPOINT_FILL_DONE seconds="+std::to_string(elapsed(stage)));
 struct Range{EndpointIndex*idx;uint64_t a,b;};std::vector<Range>ranges;
 for(auto*idx:{&incoming,&outgoing})for(uint64_t k=0;k<keys;++k)if(idx->offsets[k+1]-idx->offsets[k]>1)ranges.push_back({idx,idx->offsets[k],idx->offsets[k+1]});
 std::vector<Range>dirty;std::mutex dirty_mutex;
 #pragma omp parallel for schedule(dynamic,64)
 for(size_t i=0;i<ranges.size();++i){auto r=ranges[i];auto a=r.idx->data.begin()+r.a,b=r.idx->data.begin()+r.b;if(!std::is_sorted(a,b,[](const Endpoint&a,const Endpoint&b){return a.ts<b.ts;})){
  if(r.b-r.a>5000000){std::lock_guard<std::mutex>lock(dirty_mutex);dirty.push_back(r);}else std::sort(a,b,[](const Endpoint&a,const Endpoint&b){return a.ts<b.ts;});}}
 for(auto r:dirty)__gnu_parallel::sort(r.idx->data.begin()+r.a,r.idx->data.begin()+r.b,[](const Endpoint&a,const Endpoint&b){return a.ts<b.ts;});
 timings["endpoint_indexes_seconds"]=elapsed(stage);stage=Clock::now();log("ENDPOINT_DONE seconds="+std::to_string(timings["endpoint_indexes_seconds"]));
 __gnu_parallel::sort(edges.begin(),edges.end(),EdgeLess());timings["group_sort_seconds"]=elapsed(stage);stage=Clock::now();log("GROUP_SORT_DONE seconds="+std::to_string(timings["group_sort_seconds"]));
 std::vector<uint8_t>boundaries(total,1);
 #pragma omp parallel for schedule(static)
 for(uint64_t i=1;i<total;++i){const Edge&e=edges[i],&p=edges[i-1];if(is_default(e.type)||e.type!=p.type||e.src!=p.src||e.dst!=p.dst)continue;uint8_t fam=e.type/23;bool self=e.src==e.dst;
 bool interference=incoming.has(fam,e.src,p.ts,e.ts,self,p.uid,e.uid)||outgoing.has(fam,e.dst,p.ts,e.ts,self,p.uid,e.uid);boundaries[i]=interference?1:0;}
 timings["parallel_boundary_queries_seconds"]=elapsed(stage);stage=Clock::now();log("BOUNDARIES_DONE seconds="+std::to_string(timings["parallel_boundary_queries_seconds"]));
 std::vector<uint64_t>().swap(incoming.offsets);std::vector<Endpoint>().swap(incoming.data);std::vector<uint64_t>().swap(outgoing.offsets);std::vector<Endpoint>().swap(outgoing.data);std::vector<Range>().swap(ranges);std::vector<Range>().swap(dirty);
 constexpr int64_t NONE=INT64_MIN;std::array<std::vector<int64_t>,2>reps;if(!prepare_only){reps[0].assign(uint64_t(max_uid)+1,NONE);reps[1].assign(uint64_t(max_uid)+1,NONE);}std::array<Stats,46>stats{};
 for(const Edge&e:edges)++stats[e.type].input;
 std::ofstream causal_view{fs::path(opt.at("--shared-work"))/"cre_view.bin",std::ios::binary|std::ios::trunc};
 std::ofstream causal_members{fs::path(opt.at("--shared-work"))/"cre_members.bin",std::ios::binary|std::ios::trunc};
 causal_view.exceptions(std::ios::badbit|std::ios::failbit);causal_members.exceptions(std::ios::badbit|std::ios::failbit);
 uint64_t start=0;while(start<total){
  uint64_t end=start+1;while(end<total&&!boundaries[end])++end;const Edge&e=edges[start];
  if(!is_default(e.type)){if(!prepare_only)reps[e.type/23][e.uid]=edges[end-1].ts;++stats[e.type].reps;stats[e.type].max_group=std::max(stats[e.type].max_group,end-start);}
  if(e.type<23){
   provmesh_v2::CausalEdge causal{e.ts,edges[end-1].ts,e.src,e.dst,e.uid,uint32_t(end-start),e.type,{}};
   causal_view.write(reinterpret_cast<const char*>(&causal),sizeof(causal));
   for(uint64_t i=start;i<end;++i){provmesh_v2::CausalMember member{edges[i].uid,e.uid};causal_members.write(reinterpret_cast<const char*>(&member),sizeof(member));}
  }
  start=end;
 }
 causal_view.close();causal_members.close();
 for(auto&s:stats)s.residual=s.input-s.reps;
 std::vector<Edge>().swap(edges);std::vector<uint8_t>().swap(boundaries);timings["group_reduction_seconds"]=elapsed(stage);stage=Clock::now();log("GROUP_REDUCE_DONE seconds="+std::to_string(timings["group_reduction_seconds"]));
 if(prepare_only){
  timings["total_seconds"]=elapsed(allstart);
  const fs::path final=fs::path(opt.at("--shared-work"))/"cre_prepare_report.json",temporary=final.string()+".tmp";
  write_phase_report(temporary,events,"native_cpp_numeric_cre",threads,raw_rows,raw_rows,max_node,max_uid,estimated,event_bytes,output_mode,output_buffer_bytes,timings,stats,0);
  fs::rename(temporary,final);
  log("CRE_PREPARE_COMPLETE seconds="+std::to_string(timings["total_seconds"])+" rows="+std::to_string(raw_rows));return 0;
 }
 // Batch-parallel transform, ordered direct writes: no split CSV or copy merge.
 std::array<std::array<std::unique_ptr<CsvOutput>,2>,46>files{};std::vector<std::pair<fs::path,fs::path>>publish;
 for(int t=0;t<46;++t)for(int rep=0;rep<2;++rep){if(rep&&is_default(t))continue;fs::path final=fs::path(outdir)/(name(t)+(rep?"_CPR.csv":".csv")),tmp=final.string()+".native.tmp";files[t][rep]=std::make_unique<CsvOutput>(tmp,direct_output,size_t(output_buffer_bytes));auto header=schema.header(t,rep);files[t][rep]->write(header.data(),header.size());publish.push_back({tmp,final});}
 std::ofstream metadata{fs::path(opt.at("--shared-work"))/"cre_metadata.bin",std::ios::binary|std::ios::trunc};
 metadata.exceptions(std::ios::badbit|std::ios::failbit);
 const size_t CHUNK=32*1024*1024;size_t position=data_start;uint64_t output_rows=0;std::array<uint64_t,46>written_raw{},written_rep{};size_t batchno=0;
 while(position<m.size){std::vector<std::pair<size_t,size_t>>chunks;for(int i=0;i<threads&&position<m.size;++i){size_t end=align_line(m,std::min(m.size,position+CHUNK));chunks.push_back({position,end});position=end;}
 struct Batch{std::array<std::array<std::string,2>,46>data;std::string metadata;std::array<uint64_t,46>raw{},rep{};};std::vector<Batch>batch(chunks.size());failed=false;error.clear();
 #pragma omp parallel for schedule(static)
 for(size_t i=0;i<chunks.size();++i){try{size_t p=chunks[i].first;auto&b=batch[i];while(p<chunks[i].second){auto l=line_at(m,p);p=l.second;if(l.first.empty())continue;Fields f=fields(l.first);if(f.n!=hf.n)throw std::runtime_error("Malformed event during rewrite");uint32_t uid=u32(f.v[schema.uid],"edge ID");uint8_t t=rel_type(f.v[schema.op]);for(int family=0;family<2;++family){if(family){if(!(hm_bits[uid>>6]&(uint64_t(1)<<(uid&63))))continue;auto found=hm.by_uid.find(uid);if(found==hm.by_uid.end())throw std::runtime_error("Missing HM key during final source validation");const auto&key=hm.keys[found->second];if(f.v[schema.uuid]!=key.uuid||f.v[schema.op]!=key.op||u32(f.v[schema.src],"HM source")!=key.src||u32(f.v[schema.dst],"HM destination")!=key.dst||number(f.v[schema.ts],"HM timestamp",true)!=key.ts)throw std::runtime_error("RHG composite key disagrees with final original EVENT row");}int type=t+family*23;int64_t mx=is_default(type)?NONE:reps[family][uid];bool rep=mx!=NONE;append_row(b.data[type][rep],schema,f,l.first,type,rep,mx,host);if(family==0&&(rep||is_default(type))){const std::string operation=is_default(type)?std::string(f.v[schema.op]):"EVENT_"+BASE[type];append_cre_metadata(b.metadata,uid,f.v[schema.uuid],operation);}if(rep)++b.rep[type];else ++b.raw[type];}}}catch(const std::exception&e){failed=true;std::lock_guard<std::mutex>lock(err_mutex);if(error.empty())error=e.what();}}
 if(failed)throw std::runtime_error(error);
 for(auto&b:batch){for(int t=0;t<46;++t){written_raw[t]+=b.raw[t];written_rep[t]+=b.rep[t];output_rows+=b.raw[t]+b.rep[t];for(int rep=0;rep<2;++rep){auto&str=b.data[t][rep];if(!str.empty())files[t][rep]->write(str.data(),str.size());}}metadata.write(b.metadata.data(),b.metadata.size());}
 if(event_bytes.enabled&&release_event_pages)event_bytes.release_prefix(position);
 if(++batchno%8==0)log("WRITE_PROGRESS bytes="+std::to_string(position)+" rows="+std::to_string(output_rows)+" seconds="+std::to_string(elapsed(stage)));
 }
 metadata.close();
 for(int t=0;t<46;++t){if(written_raw[t]!=stats[t].residual||written_rep[t]!=stats[t].reps)throw std::runtime_error("Output conservation failed for "+name(t));for(auto&file:files[t])if(file)file->finish();}
 for(auto&p:publish)fs::rename(p.first,p.second);timings["rewrite_final_csv_seconds"]=elapsed(stage);timings["total_seconds"]=elapsed(allstart);
 fs::path report=fs::path(outdir)/"cre_report.json",temp=report.string()+".tmp";std::ofstream out(temp);out<<std::setprecision(12)<<"{\n  \"status\": \"ok\",\n  \"implementation\": \"native_cpp_shared_scan_cache\",\n  \"events\": "<<json_string(events)<<",\n  \"heatmap_edges\": "<<json_string(hm_path)<<",\n  \"threads\": "<<threads<<",\n  \"raw_event_rows\": "<<raw_rows<<",\n  \"encoded_rows\": "<<total<<",\n  \"heatmap_keys_matched\": "<<matched<<",\n  \"duplicate_heatmap_edge_count\": "<<hm.duplicates<<",\n  \"estimated_working_memory_bytes\": "<<estimated<<",\n  \"event_cache_mode\": "<<json_string(event_bytes.enabled?"memfd":"off")<<",\n  \"event_cache_released_bytes\": "<<event_bytes.released<<",\n  \"output_mode\": "<<json_string(output_mode)<<",\n  \"output_buffer_bytes\": "<<output_buffer_bytes<<",\n  \"stage_timings\": {";bool first=true;for(auto&v:timings){if(!first)out<<',';first=false;out<<"\n    "<<json_string(v.first)<<": "<<v.second;}out<<"\n  },\n  \"per_type\": {";for(int t=0;t<46;++t){const auto&s=stats[t];if(t)out<<',';out<<"\n    "<<json_string(name(t))<<": {\"input_rows\": "<<s.input<<", \"cpr_rows\": "<<s.reps<<", \"residual_rows\": "<<s.residual<<", \"groups\": "<<s.reps<<", \"max_group_size\": "<<s.max_group<<"}";}out<<"\n  },\n  \"validation\": {\"cpr_conservation_ok\": true, \"all_heatmap_keys_matched\": true, \"duplicate_event_ids\": 0}\n}\n";out.close();fs::rename(temp,report);log("CRE_COMPLETE seconds="+std::to_string(timings["total_seconds"])+" rows="+std::to_string(total));return 0;
 }catch(const std::exception&e){std::cerr<<"CRE_ERROR "<<e.what()<<std::endl;return 1;}
}
