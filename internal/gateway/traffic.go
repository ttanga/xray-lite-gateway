package gateway

import (
 "context"
 "encoding/json"
 "path/filepath"
 "strings"
 "time"
)

type trafficSample struct {
 Down int64 `json:"down"`
 Up int64 `json:"up"`
 DownRate int64 `json:"down_rate"`
 UpRate int64 `json:"up_rate"`
}
type checkStats struct {
 OK int64 `json:"ok"`
 Failed int64 `json:"failed"`
 TotalMS int64 `json:"total_ms"`
}
func (c *controller) countCheck(name string, healthy bool, ms int64) {
 if c.checks == nil { c.checks = make(map[string]checkStats) }
 v := c.checks[name]
 if healthy { v.OK++; v.TotalMS += ms } else { v.Failed++ }
 c.checks[name] = v
}
type trafficResult struct {
 values map[string]trafficSample
 at time.Time
 ok bool
}
type trafficState struct {
 child *child
 next, at time.Time
 pending chan trafficResult
 samples map[string]trafficSample
}
func enableTrafficStats(config xrayObject) {
 config["stats"] = xrayObject{}
 config["policy"] = xrayObject{"system":xrayObject{"statsOutboundUplink":true,"statsOutboundDownlink":true}}
}
func renderSingleStatsXray(p Profile, port int, run string) []byte {
 config := xrayConfig([]xrayObject{lanInbound(port)}, []xrayObject{vlessOutbound(p,"vpn")})
 enableTrafficStats(config)
 config["api"] = xrayObject{"tag":"control","listen":filepath.Join(run,routeSocket)+",0600","services":[]string{"StatsService"}}
 data,_ := json.Marshal(config)
 return data
}
func (c *controller) pollTraffic(now time.Time) bool {
 t := &c.stats
 if c.pid() == 0 { changed := t.child != nil; *t = trafficState{}; return changed }
 if t.child != c.child { *t = trafficState{child:c.child} }
 changed := false
 if t.pending != nil {
  select {
  case result := <-t.pending:
   t.pending = nil
   if result.ok {
    elapsed := result.at.Sub(t.at).Seconds()
    for name,v := range result.values {
     if old,ok := t.samples[name]; ok && elapsed > 0 {
      v.DownRate = int64(float64(max(0,v.Down-old.Down))/elapsed)
      v.UpRate = int64(float64(max(0,v.Up-old.Up))/elapsed)
     }
     result.values[name] = v
    }
    t.samples,t.at = result.values,result.at
   } else { t.samples = nil }
   changed = true
  default:
   return false
  }
 }
 if now.Before(t.next) { return changed }
 t.next = now.Add(5*time.Second)
 tags := map[string]string{}
 if c.chain != nil { for i,name := range c.chain.names { tags[outboundTag(i)] = name } } else if c.runningProfile != "" { tags["vpn"] = c.runningProfile }
 if len(tags)==0 { return changed }
 ch := make(chan trafficResult,1)
 t.pending = ch
 binary,server := c.xray,"unix://"+filepath.Join(c.run,routeSocket)
 go func(){
  ctx,cancel := context.WithTimeout(context.Background(),2*time.Second); defer cancel()
  out,err := runXrayAPI(ctx,binary,nil,"statsquery","-s",server,"-t","1")
  var response struct { Stat []struct { Name string `json:"name"`; Value json.RawMessage `json:"value"` } `json:"stat"` }
  result := trafficResult{at:time.Now(),values:make(map[string]trafficSample)}
  if err != nil || json.Unmarshal(out,&response)!=nil { ch<-result; return }
  for _,name := range tags { result.values[name]=trafficSample{} }
  for _,stat := range response.Stat {
   parts:=strings.Split(stat.Name,">>>")
   if len(parts)!=4 || parts[0]!="outbound" || parts[2]!="traffic" { continue }
   name,ok:=tags[parts[1]]; if !ok { continue }
   var value int64
   if json.Unmarshal(stat.Value,&value)!=nil { var str string; if json.Unmarshal(stat.Value,&str)!=nil || json.Unmarshal([]byte(str),&value)!=nil { continue } }
   v:=result.values[name]
   switch parts[3] { case "uplink":v.Up=value; case "downlink":v.Down=value }
   result.values[name]=v
  }
  result.ok=true; ch<-result
 }()
 return changed
}
