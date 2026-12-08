package dashboard

import (
	"fmt"
	"net/http"
	"strings"
)

// lang is the language of a page. English strings are the keys; zh translates
// them. {0}, {1}… are replaced by the arguments.
type lang string

const (
	english lang = "en"
	chinese lang = "zh"
)

func (l lang) code() string {
	if l == chinese {
		return "zh-CN"
	}
	return "en"
}

func (l lang) T(s string, args ...any) string {
	if l == chinese {
		if v, ok := zh[s]; ok {
			s = v
		}
	}
	for i, a := range args {
		s = strings.ReplaceAll(s, fmt.Sprintf("{%d}", i), fmt.Sprint(a))
	}
	return s
}

func langOf(r *http.Request) lang {
	if c, err := r.Cookie(langCookie); err == nil {
		switch lang(c.Value) {
		case chinese, english:
			return lang(c.Value)
		}
	}
	if al := strings.ToLower(r.Header.Get("Accept-Language")); strings.HasPrefix(al, "zh") {
		return chinese
	}
	return english
}

var zh = map[string]string{
	"Overview": "概览", "Connections": "连接", "Outbounds": "出站", "Routing": "路由", "Inbounds": "入站", "Logs": "日志",
	"Menu": "菜单", "Theme": "主题", "Language": "语言", "System": "跟随系统", "Sign out": "退出登录",
	"Sign in": "登录", "Secret": "密钥", "The secret is wrong.": "密钥不对。",
	"This instance asks for the secret set in api.secret.": "该实例设置了 api.secret，请输入密钥。",
	"Upload": "上传", "Download": "下载", "Uploaded": "已上传", "Downloaded": "已下载",
	"Memory in use": "内存占用", "{0} goroutines": "{0} 个协程", "Traffic": "流量", "Table": "表格",
	"Last two minutes": "近两分钟", "Time": "时间", "Upload and download speed over the last two minutes": "近两分钟的上传与下载速度",
	"Traffic by outbound": "按出站的流量", "Outbound": "出站", "Inbound": "入站",
	"↑ Speed": "↑ 速度", "↓ Speed": "↓ 速度", "↑ Total": "↑ 总量", "↓ Total": "↓ 总量",
	"No connections.": "没有连接。", "Instance": "实例", "Version": "版本", "Platform": "平台", "Started": "启动于", "Uptime": "运行时长",
	"since start": "自启动", "Filter: host, user, rule, outbound…": "筛选：域名、用户、规则、出站…",
	"Pause": "暂停", "Close shown": "关闭所列连接", "Host": "目标", "Network": "网络", "Source": "来源", "Route": "路由",
	"Age": "时长", "Actions": "操作", "Close": "关闭", "Close the connection to {0}": "关闭到 {0} 的连接",
	"default route": "默认出站", "Close the {0} connections shown?": "关闭所列的 {0} 条连接？",
	"Closed {0} connections.": "已关闭 {0} 条连接。", "Total ↑ {0} ↓ {1}": "合计 ↑ {0} ↓ {1}",
	"Test all": "全部测速", "Add": "新增", "Tag": "标签", "Protocol": "协议", "Health": "健康", "Last test": "测速",
	"default": "默认", "Test": "测速", "Details": "详情", "Delete": "删除", "Failed": "失败",
	"Down": "不可用", "Not watched": "未监测", "Delete outbound {0}?": "删除出站 {0}？", "Delete inbound {0}?": "删除入站 {0}？",
	"Deleted {0}.": "已删除 {0}。", "Added {0}.": "已新增 {0}。",
	"Add outbound": "新增出站", "Add inbound": "新增入站", "Add rules": "新增规则", "Add user": "新增用户",
	"As written in config.json: one object, a list, or {\"outbounds\": [...]}.":                                    "与 config.json 写法相同：一个对象、一个数组，或 {\"outbounds\": [...]}。",
	"As written in config.json: one object, a list, or {\"inbounds\": [...]}.":                                     "与 config.json 写法相同：一个对象、一个数组，或 {\"inbounds\": [...]}。",
	"As written in \"routing\": one rule, a list, or {\"rules\": [...], \"balancers\": [...]}. They are appended.": "与 \"routing\" 里的写法相同：一条规则、一个数组，或 {\"rules\": [...], \"balancers\": [...]}。追加到末尾。",
	"One entry of \"clients\" as written in config.json, or a list of them. Each needs an email.":                  "与 config.json 里 \"clients\" 的一项写法相同，也可以是数组。每个用户都要有 email。",
	"Not valid JSON: {0}": "JSON 格式错误：{0}", "Cancel": "取消",
	"Where does it go?": "这个目标走哪？", "Target": "目标", "Any inbound": "任意入站", "Check": "查询",
	"Rule": "规则", "Balancer": "负载均衡", "Note": "提示", "No rule matched: the default outbound.": "没有规则命中：走默认出站。",
	"DNS lookup": "DNS 查询", "Name": "域名", "Type": "类型", "Look up": "查询", "Addresses": "地址", "TTL": "TTL",
	"Static hosts": "静态 hosts", "DNS rules": "DNS 规则", "Servers, in order": "服务器顺序", "Error": "错误", "none": "无",
	"Balancers": "负载均衡器", "No balancers.": "没有负载均衡器。", "Selectors": "选择器",
	"Fallback": "回落", "Pinned to {0}": "已钉住 {0}", "Pin": "钉住", "Unpin": "取消钉住", "preferred": "策略首选",
	"Test members": "测速成员", "Rules": "规则", "Match": "条件", "To": "去往", "No rules.": "没有规则。",
	"Delete rule {0}?": "删除规则 {0}？", "Listen": "监听", "Port": "端口", "Users": "用户", "Users of {0}": "{0} 的用户",
	"No users.": "没有用户。", "Email": "Email", "Level": "等级", "Online IPs": "在线 IP", "Disconnect": "断开",
	"Remove": "移除", "Remove user {0}?": "移除用户 {0}？", "Removed {0}.": "已移除 {0}。", "Hide": "收起",
	"Filter lines": "筛选日志", "Follow": "跟随最新", "Clear": "清空",
	"Lines below the configured loglevel are never produced.":                         "低于配置中 loglevel 的日志不会产生。",
	"It is removed from the running instance; the configuration file is not changed.": "只从运行中的实例里删除，配置文件不变。",
	"The user is removed and its connections are closed.":                             "用户会被移除，其连接立即断开。",
	"Pinned {0} to {1}.": "{0} 已钉住 {1}。", "Unpinned {0}.": "{0} 已取消钉住。", "Updated.": "已更新。",
	"Nothing here.": "没有内容。", "Live": "实时", "Unreachable": "连不上",
	"No outbounds.": "没有出站。", "No inbounds.": "没有入站。", "Open the menu": "打开菜单",
	"Testing…": "测速中…", "Confirm": "确认",
	"{0} more not drawn: filter to find them.": "另有 {0} 条未列出：用筛选找到它们。", "{0} since start": "自启动 {0}",
	"Alive": "可用", "Configuration": "配置", "Filter": "筛选", "Memory from the OS": "向系统申请的内存",
	"No members: no outbound matches the selectors.": "没有成员：没有出站匹配选择器。", "now": "现在",
	"Only rules with a ruleTag can be deleted.": "只有设置了 ruleTag 的规则可以删除。", "pinned": "已钉住", "State": "状态",
	"Tested {0} outbounds: {1} answered.": "已测速 {0} 个出站：{1} 个有响应。",
	"Warning":                             "警告", "Info": "信息", "Debug": "调试",
}
