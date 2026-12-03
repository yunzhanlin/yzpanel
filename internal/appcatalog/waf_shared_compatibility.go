package appcatalog
import "errors"
// The mainline published a separate exact platform-scoped shared-rules
// contract before applications gained the independent signed country channel.
// These are distinct closed contracts; legacy metadata must never borrow the
// country handler or its data authority merely because the version is equal.
const WAFSharedRulesFeature="waf-shared-rules-update-v1"
func validateMainlineSharedWAFRequirement(m Manifest,available func(string)bool)(bool,error){
 found:=false
 for _,feature:=range m.RequiredPanelFeatures {found=found||feature==WAFSharedRulesFeature}
 if !found{return false,nil}
 if m.ID!="nginx-waf"||m.Version!="2.6.0"||m.Delivery.Provider!="panel-module"||m.Delivery.Target!="nginx-waf"||m.Delivery.ManageRoute!="security"||len(m.RequiredPanelFeatures)!=1||m.CountryDataChannel!=nil||m.GeoDataChannel!=nil||m.RuleDataChannel!=nil||len(m.RuleFeeds)!=0{return true,errors.New("原主线共享规则版本及独立数据权限声明不一致")}
 if !available(WAFSharedRulesFeature){return true,errors.New("当前面板未实现原主线共享规则处理器")}
 return true,nil
}

// Stable registry identifier used by retained mainline journal receipts.
const IntrusionRegistryID = "anti-intrusion"
