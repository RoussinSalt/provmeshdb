// Import-ready node CSV preparation. Preserves CSV logical values, quotes and row order.
// RHG metadata extraction is optional within the same bounded node CSV scan.
#include "csv_output.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstring>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <deque>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
namespace fs=std::filesystem;
using Clock=std::chrono::steady_clock;
double elapsed(Clock::time_point t){return std::chrono::duration<double>(Clock::now()-t).count();}
struct Mapping {
 int fd=-1; size_t size=0; char* p=nullptr;
 Mapping(const fs::path&path,bool write=false,size_t length=0){
  fd=open(path.c_str(),write?O_RDWR|O_CREAT|O_TRUNC:O_RDONLY,0664); if(fd<0)throw std::runtime_error("open failed: "+path.string());
  if(write){if(ftruncate(fd,length))throw std::runtime_error("ftruncate failed");size=length;}
  else {struct stat st;if(fstat(fd,&st))throw std::runtime_error("stat failed");size=st.st_size;}
  if(size){p=(char*)mmap(nullptr,size,write?PROT_READ|PROT_WRITE:PROT_READ,MAP_SHARED,fd,0);if(p==MAP_FAILED){p=nullptr;throw std::runtime_error("mmap failed");}madvise(p,size,MADV_SEQUENTIAL);}
 }
 ~Mapping(){if(p)munmap(p,size);if(fd>=0)close(fd);}
 Mapping(const Mapping&)=delete;
};
void parallel(size_t count,unsigned workers,const std::function<void(size_t)>&fn){
 std::atomic<size_t> next{0};std::atomic<bool> failed{false};std::exception_ptr error;std::mutex mutex;
 auto work=[&]{while(!failed){size_t i=next.fetch_add(1);if(i>=count)break;try{fn(i);}catch(...){std::lock_guard<std::mutex>lock(mutex);if(!error)error=std::current_exception();failed=true;}}};
 std::vector<std::thread> pool;for(unsigned i=0;i<std::min<size_t>(workers,count);++i)pool.emplace_back(work);for(auto&t:pool)t.join();if(error)std::rethrow_exception(error);
}
std::string trim(std::string s){size_t a=s.find_first_not_of(" \t\r\n\v\f");if(a==std::string::npos)return "";size_t b=s.find_last_not_of(" \t\r\n\v\f");return s.substr(a,b-a+1);}
std::string quote(std::string_view s){if(s.find_first_of(",\"\r\n")==std::string_view::npos)return std::string(s);std::string o="\"";for(char c:s){o+=c;if(c=='\"')o+=c;}return o+'\"';}
std::string json(std::string_view s){std::string o="\"";for(unsigned char c:s){switch(c){case '\"':o+="\\\"";break;case '\\':o+="\\\\";break;case '\n':o+="\\n";break;case '\r':o+="\\r";break;case '\t':o+="\\t";break;default:if(c<32){char b[7];snprintf(b,sizeof b,"\\u%04x",c);o+=b;}else o+=c;}}return o+'\"';}
// Standard CSV quote parity is even at every logical record boundary, including escaped quotes.
size_t next_record(const char*p,size_t start,size_t end){
 size_t pos=start;bool in=false;
 while(pos<end){const char*nl=(const char*)memchr(p+pos,'\n',end-pos);size_t stop=nl?size_t(nl-p):end;
  const char*q=p+pos;while(q<p+stop){q=(const char*)memchr(q,'\"',p+stop-q);if(!q)break;in=!in;++q;}
  if(!in)return nl?stop+1:end;pos=stop+1;
 }
 if(in)throw std::runtime_error("Unclosed quoted CSV record");return end;
}
std::string_view content(const char*p,size_t a,size_t b){if(b>a&&p[b-1]=='\n')--b;if(b>a&&p[b-1]=='\r')--b;return {p+a,b-a};}
void fields(std::string_view s,std::vector<std::string_view>&out){
 out.clear();size_t pos=0;
 while(true){size_t start=pos;
  if(pos<s.size()&&s[pos]=='\"'){
   ++pos;bool closed=false;while(pos<s.size()){const char*q=(const char*)memchr(s.data()+pos,'\"',s.size()-pos);if(!q)break;pos=q-s.data()+1;if(pos<s.size()&&s[pos]=='\"'){++pos;continue;}closed=true;break;}
   if(!closed)throw std::runtime_error("Unclosed quoted CSV field");if(pos<s.size()&&s[pos]!=',')throw std::runtime_error("Nonstandard characters following quoted CSV field");
  }else{const char*c=(const char*)memchr(s.data()+pos,',',s.size()-pos);pos=c?size_t(c-s.data()):s.size();if(s.substr(start,pos-start).find('\"')!=std::string_view::npos)throw std::runtime_error("Unquoted double quote in CSV input");}
  out.emplace_back(s.data()+start,pos-start);if(pos>=s.size())break;++pos;
 }
}
std::string decode(std::string_view s){if(s.size()>=2&&s.front()=='\"'&&s.back()=='\"'){std::string o;o.reserve(s.size()-2);for(size_t i=1;i+1<s.size();++i){o+=s[i];if(s[i]=='\"'&&i+2<s.size()&&s[i+1]=='\"')++i;}return o;}return std::string(s);}
std::vector<std::string> decoded(const std::vector<std::string_view>&r){std::vector<std::string>o;o.reserve(r.size());for(auto v:r)o.push_back(decode(v));return o;}
std::string csvrow(const std::vector<std::string>&r){std::string o;for(size_t i=0;i<r.size();++i){if(i)o+=',';o+=quote(r[i]);}return o+'\n';}
size_t column(const std::vector<std::string>&h,const std::string&name){auto it=std::find(h.begin(),h.end(),name);if(it==h.end())throw std::runtime_error("Missing CSV column: "+name);return it-h.begin();}
// Match Python int(index_id) for decimal IDs without narrowing large IDs.
std::string index_key(std::string s){
 s=trim(std::move(s));if(s.empty())throw std::runtime_error("Empty metadata index_id");
 bool neg=false;size_t p=0;if(s[0]=='+'||s[0]=='-'){neg=s[0]=='-';++p;}
 if(p==s.size())throw std::runtime_error("Invalid metadata index_id");
 for(size_t i=p;i<s.size();++i)if(s[i]<'0'||s[i]>'9')throw std::runtime_error("Invalid metadata index_id: "+s);
 while(p+1<s.size()&&s[p]=='0')++p;std::string out=s.substr(p);if(neg&&out!="0")out.insert(out.begin(),'-');return out;
}
struct Scores {
 std::unordered_map<std::string,std::string> values;
 explicit Scores(const fs::path&path){
  Mapping f(path);size_t pos=next_record(f.p,0,f.size);std::vector<std::string_view>r;fields(content(f.p,0,pos),r);auto h=decoded(r);size_t id=column(h,"node_id"),score=column(h,"anomaly_score");
  while(pos<f.size){size_t end=next_record(f.p,pos,f.size);fields(content(f.p,pos,end),r);values[index_key(decode(r[id]))]=decode(r[score]);pos=end;}
 }
};
struct Heatmap {
 std::unordered_set<std::string> ids;std::vector<uint64_t>bits;
 bool canonical(std::string_view s,uint64_t&n)const{if(s.empty()||s.size()>19||(s.size()>1&&s[0]=='0'))return false;auto r=std::from_chars(s.data(),s.data()+s.size(),n);return r.ec==std::errc()&&r.ptr==s.data()+s.size();}
 void prepare(){uint64_t max=0,n;for(auto&s:ids)if(canonical(s,n)&&n<1000000000ULL)max=std::max(max,n);bits.assign(max/64+1,0);for(auto&s:ids)if(canonical(s,n)&&n/64<bits.size())bits[n/64]|=uint64_t(1)<<(n%64);}
 bool contains(std::string_view s,bool*is_canonical=nullptr)const{uint64_t n;bool c=canonical(s,n);if(is_canonical)*is_canonical=c;if(c&&n/64<bits.size())return (bits[n/64]>>(n%64))&1;return ids.find(std::string(s))!=ids.end();}
 void load_ids(const fs::path&path,Heatmap*metadata=nullptr){
  Mapping f(path);const auto*values=reinterpret_cast<const uint32_t*>(f.p);
  for(size_t i=0;i<f.size/sizeof(uint32_t);++i){auto id=std::to_string(values[i]);ids.insert(id);if(metadata)metadata->ids.insert(std::move(id));}
 }
 void load(const fs::path&path,bool nodes,Heatmap*metadata=nullptr){Mapping f(path);if(!f.size)throw std::runtime_error("Empty heatmap CSV");size_t pos=next_record(f.p,0,f.size);std::vector<std::string_view>r;fields(content(f.p,0,pos),r);auto h=decoded(r);size_t id=0,a=0,b=0;std::vector<size_t>prefs;
  if(nodes){id=column(h,"node_id");for(auto name:{"neo4j_node_id_property","neo4j_index_id_property","node_id"}){auto it=std::find(h.begin(),h.end(),name);if(it!=h.end())prefs.push_back(it-h.begin());}}
  else{a=column(h,"src_node_id");b=column(h,"dst_node_id");}
  while(pos<f.size){size_t end=next_record(f.p,pos,f.size);fields(content(f.p,pos,end),r);if(r.size()!=h.size())throw std::runtime_error("Malformed heatmap CSV");
   if(nodes){if(metadata){auto s=decode(r[id]);if(!s.empty())metadata->ids.insert(index_key(std::move(s)));}for(size_t j:prefs){auto s=decode(r[j]);if(!s.empty()){ids.insert(std::move(s));break;}}}
   else{auto x=decode(r[a]);auto y=decode(r[b]);if(metadata){if(!x.empty())metadata->ids.insert(index_key(x));if(!y.empty())metadata->ids.insert(index_key(y));}if(!x.empty())ids.insert(std::move(x));if(!y.empty())ids.insert(std::move(y));}pos=end;
  }
 }
};
struct MetadataEntry {std::string id,node_type,label;};
struct MetadataSink {
 fs::path final_path,temp_path;std::vector<char>buffer;std::ofstream output;std::unordered_set<std::string>seen;bool published=false;
 explicit MetadataSink(const fs::path&path):final_path(path),temp_path(path.string()+".tmp"),buffer(4*1024*1024){
  if(!path.parent_path().empty())fs::create_directories(path.parent_path());output.rdbuf()->pubsetbuf(buffer.data(),buffer.size());output.open(temp_path,std::ios::binary|std::ios::trunc);
  if(!output)throw std::runtime_error("Cannot create metadata output: "+path.string());output<<"node_id,node_type,label\n";
 }
 ~MetadataSink(){if(!published){output.close();std::error_code ec;fs::remove(temp_path,ec);}}
 void add(const std::vector<MetadataEntry>&entries){for(const auto&e:entries)if(seen.insert(e.id).second){auto row=csvrow({e.id,e.node_type,e.label});output.write(row.data(),row.size());if(!output)throw std::runtime_error("Metadata output write failed");}}
 void finish(){output.close();if(!output)throw std::runtime_error("Metadata output close failed");fs::rename(temp_path,final_path);published=true;}
};
struct Risk {std::vector<double> bounds;std::vector<std::string>texts,suffixes,labels;
 explicit Risk(std::string text){size_t p=0;while(true){auto e=text.find(',',p);auto t=trim(text.substr(p,e==std::string::npos?e:e-p));if(t.empty())throw std::runtime_error("Empty risk bound");double n=std::stod(t);if(!std::isfinite(n)||(!bounds.empty()&&n<=bounds.back()))throw std::runtime_error("Invalid risk bounds");bounds.push_back(n);texts.push_back(t);if(e==std::string::npos)break;p=e+1;}if(bounds.size()<2||bounds.size()>250)throw std::runtime_error("Need 2..250 risk bounds");
  labels={"RISK_UNKNOWN","RISK_UNDERFLOW","RISK_OVERFLOW"};suffixes={",-1,RISK_UNKNOWN,,\n",",-2,RISK_UNDERFLOW,,\n",",999,RISK_OVERFLOW,,\n"};
  for(size_t i=0;i+1<bounds.size();++i){std::string label="R"+std::to_string(i)+"_["+texts[i]+","+texts[i+1]+(i+2==bounds.size()?"]":")");labels.push_back(label);suffixes.push_back(","+std::to_string(i)+","+quote(label)+","+texts[i]+","+texts[i+1]+"\n");}
 }
 uint8_t classify(std::string flag,std::string score,bool&has)const{flag=trim(flag);for(char&c:flag)c=std::tolower((unsigned char)c);has=(flag=="true"||flag=="t"||flag=="1"||flag=="yes"||flag=="y");score=trim(score);if(!has||score.empty())return 0;char*end=nullptr;double n=strtod(score.c_str(),&end);if(end!=score.c_str()+score.size()||end==score.c_str()||std::isnan(n))throw std::runtime_error("Invalid/unassignable node score: "+score);if(n<bounds.front())return 1;if(n>bounds.back())return 2;for(size_t i=0;i+1<bounds.size();++i)if(n>=bounds[i]&&(i+2==bounds.size()?n<=bounds[i+1]:n<bounds[i+1]))return i+3;throw std::runtime_error("Unassignable risk score");}
};
struct Stats {uint64_t rows=0,tagged=0,scored=0,unknown=0,fast=0;std::vector<uint64_t>buckets;std::unordered_set<std::string>found;explicit Stats(size_t n):buckets(n,0){};void add(const Stats&s){rows+=s.rows;tagged+=s.tagged;scored+=s.scored;unknown+=s.unknown;fast+=s.fast;for(size_t i=0;i<buckets.size();++i)buckets[i]+=s.buckets[i];found.insert(s.found.begin(),s.found.end());}};
struct Plan{uint64_t pos;uint32_t len;uint8_t risk;uint8_t changed;uint16_t padding=0;};
struct Chunk {size_t start=0,end=0,output_size=0,output_start=0;std::vector<Plan>rows;Stats stats;Chunk(size_t n):stats(n){};};
const std::array<std::string,4> RISK_COLS={"riskBucket:int","riskBucketLabel:string","riskBucketLower:double","riskBucketUpper:double"};
std::string append_tag(std::string value){size_t p=0;while(true){auto e=value.find(';',p);if(value.substr(p,e==std::string::npos?e:e-p)=="RiskHeatmapNode")return value;if(e==std::string::npos)break;p=e+1;}return value.empty()?"RiskHeatmapNode":value+";RiskHeatmapNode";}
struct NodeResult {Stats stats;double classify_seconds=0,write_seconds=0,elapsed_seconds=0;size_t input_bytes=0,output_bytes=0;uint64_t released_input_bytes=0;NodeResult(size_t n):stats(n){};};
// Bound the live working set and read each input byte sequentially only once from disk.
// The producer finds complete CSV records; workers transform independent byte blocks;
// the writer drains futures in input order directly into the single final CSV.
NodeResult process_stream(const fs::path&input,const fs::path&output,const Heatmap&hm,const Risk&risk,const Scores&scores,unsigned workers,const std::string&idname,const std::string&labelname,const std::string&scorename,const std::string&flagname,const Heatmap&metadata_targets,MetadataSink*metadata_sink,bool direct_output,size_t output_buffer_bytes,bool drop_input_cache){
 auto started=Clock::now();Mapping f(input);if(!f.size)throw std::runtime_error("Empty node CSV "+input.string());
 size_t header_end=next_record(f.p,0,f.size);std::vector<std::string_view>r;fields(content(f.p,0,header_end),r);auto h=decoded(r);
 size_t id=column(h,idname),label=column(h,labelname);
 size_t metadata_id=column(h,"index_id");auto optional=[&](const std::string&name){auto it=std::find(h.begin(),h.end(),name);return it==h.end()?-1:int(it-h.begin());};
 int score=optional(scorename),flag=optional(flagname);
 int metadata_type=optional("node_type"),metadata_path=optional("path"),metadata_cmd=optional("cmd"),metadata_src_addr=optional("src_addr"),metadata_src_port=optional("src_port"),metadata_dst_addr=optional("dst_addr"),metadata_dst_port=optional("dst_port");
 const bool same_targets=metadata_sink&&hm.ids==metadata_targets.ids;
 std::vector<size_t>base;std::vector<std::string>oh;for(size_t i=0;i<h.size();++i)if(std::find(RISK_COLS.begin(),RISK_COLS.end(),h[i])==RISK_COLS.end()){base.push_back(i);oh.push_back(h[i]);}
 bool oldrisk=base.size()!=h.size();size_t output_label=std::find(base.begin(),base.end(),label)-base.begin();
 size_t output_score;if(score<0){output_score=oh.size();oh.push_back(scorename);}else output_score=std::find(base.begin(),base.end(),size_t(score))-base.begin();
 size_t output_flag;if(flag<0){output_flag=oh.size();oh.push_back(flagname);}else output_flag=std::find(base.begin(),base.end(),size_t(flag))-base.begin();
 size_t output_columns=oh.size();for(auto&s:RISK_COLS)oh.push_back(s);std::string header=csvrow(oh);
 struct Part{std::string bytes;Stats stats;std::vector<MetadataEntry>metadata;size_t begin=0,end=0;explicit Part(size_t n):stats(n){}};
 auto transform=[&](size_t begin,size_t end){Part part(risk.labels.size());part.begin=begin;part.end=end;part.bytes.reserve((end-begin)*11/10+4096);std::vector<std::string_view>v;v.reserve(h.size());std::unordered_set<std::string>metadata_seen;
  for(size_t p=begin;p<end;){size_t e=next_record(f.p,p,end);auto raw=content(f.p,p,e);fields(raw,v);if(v.size()!=h.size())throw std::runtime_error("Node CSV field count mismatch at byte "+std::to_string(p));
   std::string node=decode(v[id]),score_key=index_key(decode(v[metadata_id]));auto entry=scores.values.find(score_key);bool has=entry!=scores.values.end();std::string score_value=has?entry->second:"0",flag_value=has?"true":"false";bool node_canonical=false,tagged=hm.contains(node,&node_canonical);uint8_t bucket=risk.classify(flag_value,score_value,has);
   // Most production IDs equal index_id, so re-use the already computed membership.
   // The fallback is independent of tagging and handles differing IDs/decimal spellings.
   std::string metadata_key;bool wanted=false;
   if(metadata_sink){
    if(same_targets&&node_canonical&&v[metadata_id]==v[id]){wanted=tagged;if(wanted)metadata_key=node;}
    else{metadata_key=score_key;wanted=metadata_targets.contains(metadata_key);}
   }
   if(wanted&&metadata_seen.insert(metadata_key).second){
    auto get=[&](int i){return i<0?std::string():decode(v[size_t(i)]);};std::string type=get(metadata_type),text;
    if(type=="subject"){text=get(metadata_cmd);if(text.empty())text=get(metadata_path);}
    else if(type=="file")text=get(metadata_path);
    else if(type=="netflow")text=get(metadata_src_addr)+":"+get(metadata_src_port)+"->"+get(metadata_dst_addr)+":"+get(metadata_dst_port);
    part.metadata.push_back({std::move(metadata_key),std::move(type),std::move(text)});
   }
   bool updated=score<0||flag<0||decode(v[size_t(score)])!=score_value||decode(v[size_t(flag)])!=flag_value;
   if(tagged||oldrisk||updated){std::vector<std::string>values;values.reserve(output_columns);for(size_t j:base)values.push_back(decode(v[j]));values.resize(output_columns);values[output_score]=score_value;values[output_flag]=flag_value;if(tagged)values[output_label]=append_tag(values[output_label]);auto text=csvrow(values);text.pop_back();part.bytes+=text;}
   else{part.bytes.append(raw.data(),raw.size());++part.stats.fast;}
   part.bytes+=risk.suffixes[bucket];++part.stats.rows;part.stats.scored+=has;part.stats.unknown+=bucket==0;++part.stats.buckets[bucket];if(tagged){++part.stats.tagged;part.stats.found.insert(std::move(node));}p=e;
  }return part;};
 NodeResult result(risk.labels.size());result.input_bytes=f.size;fs::path temp=output.string()+".tmp";
 std::deque<std::future<Part>>pending;
 try{
  CsvOutput dest(temp,direct_output,output_buffer_bytes);
  dest.write(header.data(),header.size());result.output_bytes=header.size();
  auto drain=[&]{Part part=pending.front().get();pending.pop_front();auto wt=Clock::now();dest.write(part.bytes.data(),part.bytes.size());result.write_seconds+=elapsed(wt);result.output_bytes+=part.bytes.size();result.stats.add(part.stats);if(metadata_sink)metadata_sink->add(part.metadata);
   // Exclude boundary pages shared with an earlier/later CSV record. All views
   // into the interior are dead after this part has been transformed and copied.
   if(drop_input_cache){const size_t page=size_t(sysconf(_SC_PAGESIZE));const size_t a=(part.begin+page-1)/page*page,b=part.end/page*page;if(b>a){
    if(madvise(f.p+a,b-a,MADV_DONTNEED))throw std::runtime_error("Node source madvise failed");
    const int code=posix_fadvise(f.fd,off_t(a),off_t(b-a),POSIX_FADV_DONTNEED);if(code)throw std::runtime_error("Node source fadvise failed: "+std::string(strerror(code)));
    result.released_input_bytes+=b-a;
   }}
  };
  size_t begin=header_end;constexpr size_t TARGET_BYTES=16*1024*1024;
  while(begin<f.size){size_t end=begin,goal=std::min(f.size,begin+TARGET_BYTES);while(end<goal)end=next_record(f.p,end,f.size);
   pending.push_back(std::async(std::launch::async,transform,begin,end));begin=end;if(pending.size()>=workers)drain();
  }
  while(!pending.empty())drain();auto wt=Clock::now();dest.finish();if(dest.bytes()!=result.output_bytes)throw std::runtime_error("Node output byte conservation failed");fs::rename(temp,output);result.write_seconds+=elapsed(wt);
 }catch(...){for(auto&future:pending)if(future.valid())future.wait();std::error_code ec;fs::remove(temp,ec);throw;}
 result.elapsed_seconds=elapsed(started);result.classify_seconds=result.elapsed_seconds-result.write_seconds;
 std::cerr<<"nodes "<<input.filename()<<" rows="<<result.stats.rows<<" seconds="<<result.elapsed_seconds<<" bytes="<<result.output_bytes<<" mode=bounded-stream direct="<<direct_output<<" released_input_bytes="<<result.released_input_bytes<<"\n";
 return result;
}

int main(int argc,char**argv){try{std::unordered_map<std::string,std::string>a;for(int i=1;i<argc;++i){std::string k=argv[i];if(k=="--overwrite"||k=="--allow-missing-heatmap-nodes"||k=="--keep-input-cache")a[k]="1";else{if(i+1>=argc)throw std::runtime_error("Missing argument "+k);a[k]=argv[++i];}}auto get=[&](const std::string&k,std::string d=""){auto it=a.find(k);return it==a.end()?d:it->second;};for(auto k:{"--raw-dir","--out-dir","--risk-bounds"})if(get(k).empty())throw std::runtime_error(std::string("Required ")+k);unsigned threads=std::max(1,std::stoi(get("--threads","4")));std::string output_mode=get("--output-mode","buffered");if(output_mode!="direct"&&output_mode!="buffered")throw std::runtime_error("output-mode must be direct or buffered");bool direct_output=output_mode=="direct";size_t output_buffer_bytes=std::stoull(get("--output-buffer-bytes","4194304"));bool drop_input_cache=get("--keep-input-cache").empty();auto started=Clock::now();const bool metadata_enabled=!get("--metadata-out").empty();Heatmap hm,metadata_targets;Heatmap*targets=metadata_enabled?&metadata_targets:nullptr;if(!get("--heatmap-node-ids").empty())hm.load_ids(get("--heatmap-node-ids"),targets);else{hm.load(get("--heatmap-nodes"),true,targets);hm.load(get("--heatmap-edges"),false,targets);}hm.prepare();if(metadata_enabled)metadata_targets.prepare();double heat_seconds=elapsed(started);Risk risk(get("--risk-bounds"));fs::path raw=get("--raw-dir"),out=get("--out-dir");fs::create_directories(out);fs::path metadata_path=get("--metadata-out");if(metadata_enabled&&fs::exists(metadata_path)&&get("--overwrite").empty())throw std::runtime_error("Metadata output exists: "+metadata_path.string());std::unique_ptr<MetadataSink>metadata_sink;if(metadata_enabled)metadata_sink=std::make_unique<MetadataSink>(metadata_path);Stats total(risk.labels.size());std::map<std::string,NodeResult>results;std::map<std::string,std::string>input_names,output_names;
 Scores scores(get("--score-updates",(raw/"node_scores.csv").string()));
 for(auto kind:{"file","netflow","subject"}){std::string k=kind;fs::path in=get("--"+k+"-nodes",(raw/(k+"_nodes.csv")).string());fs::path dest=out/("cadets_e3_neo4j_"+k+"_nodes_full.hm.csv");if(fs::exists(dest)&&get("--overwrite").empty())throw std::runtime_error("Output exists: "+dest.string());auto r=process_stream(in,dest,hm,risk,scores,threads,get("--node-id-col","neo4j_id:ID(TraceNode)"),get("--label-col",":LABEL"),get("--score-col","anomaly_score:double"),get("--has-score-col","has_intermediate_score:boolean"),metadata_targets,metadata_sink.get(),direct_output,output_buffer_bytes,drop_input_cache);total.add(r.stats);input_names[k]=in;output_names[k]=dest;results.emplace(k,std::move(r));}
 if(metadata_sink)metadata_sink->finish();size_t metadata_written=metadata_sink?metadata_sink->seen.size():0;size_t metadata_missing=metadata_targets.ids.size()-metadata_written;
 size_t missing=hm.ids.size()-total.found.size();bool ok=!missing||!get("--allow-missing-heatmap-nodes").empty();std::ofstream report(out/"node_report.json");report<<std::setprecision(15)<<"{\n  \"status\": "<<json(ok?(missing?"warning":"ok"):"failed")<<",\n  \"elapsed_seconds\": "<<elapsed(started)<<",\n  \"heatmap_load_seconds\": "<<heat_seconds<<",\n  \"threads\": "<<threads<<",\n  \"output_mode\": "<<json(output_mode)<<",\n  \"drop_input_cache\": "<<(drop_input_cache?"true":"false")<<",\n  \"heatmap_nodes_total\": "<<hm.ids.size()<<",\n  \"heatmap_nodes_tagged\": "<<total.found.size()<<",\n  \"missing_heatmap_nodes\": "<<missing<<",\n  \"total_rows\": "<<total.rows<<",\n  \"stats\": {";bool first=true;for(auto&entry:results){if(!first)report<<",";first=false;auto&r=entry.second;auto&s=r.stats;report<<"\n    "<<json(entry.first)<<": {\"rows\": "<<s.rows<<", \"tagged\": "<<s.tagged<<", \"scored\": "<<s.scored<<", \"unknown\": "<<s.unknown<<", \"fast_rows\": "<<s.fast<<", \"classify_seconds\": "<<r.classify_seconds<<", \"write_seconds\": "<<r.write_seconds<<", \"elapsed_seconds\": "<<r.elapsed_seconds<<", \"input_bytes\": "<<r.input_bytes<<", \"output_bytes\": "<<r.output_bytes<<", \"released_input_bytes\": "<<r.released_input_bytes<<", \"bucket_counts\": {";bool fb=true;for(size_t i=0;i<risk.labels.size();++i)if(s.buckets[i]){if(!fb)report<<",";fb=false;report<<json(risk.labels[i])<<":"<<s.buckets[i];}report<<"}}";}report<<"\n  },\n  \"outputs\": {";first=true;for(auto&x:output_names){if(!first)report<<",";first=false;report<<json(x.first)<<":"<<json(x.second);}report<<"},\n  \"input_paths\": {";first=true;for(auto&x:input_names){if(!first)report<<",";first=false;report<<json(x.first)<<":"<<json(x.second);}report<<"},\n  \"metadata_path\": "<<(metadata_enabled?json(metadata_path.string()):"null")<<",\n  \"metadata_nodes_requested\": "<<metadata_targets.ids.size()<<",\n  \"metadata_nodes_written\": "<<metadata_written<<",\n  \"missing_metadata_nodes\": "<<metadata_missing<<",\n  \"timing_scope\": \"includes heatmap loading, bounded safe CSV block streaming, optional RHG metadata extraction and output close/rename; excludes compilation; no fsync; classify_seconds includes producer reads and worker waits while write_seconds counts blocking output calls\"\n}\n";report.close();return ok?0:2;
 }catch(const std::exception&e){std::cerr<<"nodes_native: "<<e.what()<<"\n";return 1;}}
