package policy

// Approval modes understood by Codex for MCP tools.
const (
	ModeApprove = "approve" // run without asking
	ModePrompt  = "prompt"  // ask every time
	ModeWrites  = "writes"  // ask unless the tool declares itself read-only
	ModeAuto    = "auto"    // let Codex decide from the tool's annotations
)

// ToolInfo describes a browser tool that may be allowed.
type ToolInfo struct {
	Default bool   // allowed when the config says nothing
	Mode    string // approval mode when the config says nothing
}

// BrowserTools lists every browser tool that may ever be allowed. A tool that
// is missing here (evaluate_script, upload_file, ...) cannot be enabled.
var BrowserTools = map[string]ToolInfo{
	"navigate_page":   {true, ModeApprove},
	"new_page":        {true, ModeApprove},
	"list_pages":      {true, ModeApprove},
	"select_page":     {true, ModeApprove},
	"close_page":      {true, ModeApprove},
	"wait_for":        {true, ModeApprove},
	"take_snapshot":   {true, ModeApprove},
	"take_screenshot": {true, ModeApprove},
	"hover":           {true, ModeApprove},

	"click":         {true, ModePrompt},
	"drag":          {true, ModePrompt},
	"fill":          {true, ModePrompt},
	"fill_form":     {true, ModePrompt},
	"type_text":     {true, ModePrompt},
	"press_key":     {true, ModePrompt},
	"handle_dialog": {true, ModePrompt},

	"click_at":                         {false, ModePrompt},
	"list_network_requests":            {false, ModePrompt},
	"get_network_request":              {false, ModePrompt},
	"list_console_messages":            {false, ModePrompt},
	"get_console_message":              {false, ModePrompt},
	"get_css_styles":                   {false, ModePrompt},
	"emulate":                          {false, ModePrompt},
	"resize_page":                      {false, ModePrompt},
	"lighthouse_audit":                 {false, ModePrompt},
	"performance_start_trace":          {false, ModePrompt},
	"performance_stop_trace":           {false, ModePrompt},
	"performance_analyze_insight":      {false, ModePrompt},
	"performance_analyze_custom_track": {false, ModePrompt},
}

// BuiltinTools lists the Codex built-in tools that may ever be allowed.
var BuiltinTools = map[string]bool{
	"update_plan":        true,
	"request_user_input": true,
}

// StrippedTools are built-in tools Codex offers no setting to turn off. The
// relay removes them from requests, so the LLM never learns about them.
var StrippedTools = map[string]bool{
	"list_mcp_resources":          true,
	"list_mcp_resource_templates": true,
	"read_mcp_resource":           true,
}
