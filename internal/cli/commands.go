package cli

import (
	"github.com/jessevdk/go-flags"
)

// command adapts a function to go-flags.
type command struct{ run func() error }

// Execute implements flags.Commander.
func (c *command) Execute([]string) error { return c.run() }

// named is a command on one object.
type named struct {
	run  func(name string) error
	Args struct {
		Name string `positional-arg-name:"name" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (n *named) Execute([]string) error { return n.run(n.Args.Name) }

func (c *CLI) addCommands(p *flags.Parser) {
	add := func(parent *flags.Command, name, short, long string, cmd any) *flags.Command {
		pc, err := parent.AddCommand(name, short, long, cmd)
		if err != nil {
			panic(err)
		}
		return pc
	}
	group := func(name, short string) *flags.Command { return add(p.Command, name, short, "", &struct{}{}) }

	add(p.Command, "login", "Open a session on the server", "With --username it asks for the password on the terminal, or reads it from stdin.\nWithout, it opens the browser on the identity provider of the server.\nFor automation use an API key instead: CHARK_API_KEY.", &loginCmd{cli: c})
	add(p.Command, "logout", "End the session", "", &command{c.logout})
	add(p.Command, "whoami", "Show who you are for the server", "", &command{c.whoami})
	add(p.Command, "password", "Change your password", "Reads the current password and the new one, from the terminal or from two lines of stdin.\nIt ends every session of yours.", &command{c.password})

	const formats = "Formats: table, chark-json, cyclonedx-json, cyclonedx-xml, cbom-json, cbom-xml, spdx-json, sarif, openvex-json, pqc, html.\n" +
		"A format followed by =FILE is written to that file: -f cyclonedx-json=bom.json."
	add(p.Command, "scan", "Scan something and write the reports",
		"Sends a file or a directory to the server, or asks it to clone a git repository (https URL),\n"+
			"waits for the scan and writes the reports. The scan belongs to a target of the project:\n"+
			"with only --target the repository registered there is scanned. Without --format the result is a table on stdout.\n"+formats,
		&scanCmd{cli: c, defaultFormat: "table"})
	add(p.Command, "sbom", "Write an SBOM (CycloneDX JSON on stdout by default)",
		"Same as scan, with cyclonedx-json as the default format.", &scanCmd{cli: c, defaultFormat: "cyclonedx-json"})
	add(p.Command, "cbom", "Write a CBOM: the cryptography that is used (CycloneDX JSON on stdout by default)",
		"Same as scan, with cbom-json as the default format.", &scanCmd{cli: c, defaultFormat: "cbom-json"})
	add(p.Command, "pqc", "Write the plan for the migration to post-quantum cryptography",
		"Same as scan, with pqc as the default format: what to change, where, and until when each --profile allows it.\n"+
			"chark report SCAN_ID -f pqc --profile ID applies other profiles without scanning again.", &scanCmd{cli: c, defaultFormat: "pqc"})
	add(p.Command, "report", "Write the reports of a past scan", "Downloads the reports of a scan, without scanning again.\n"+formats, &reportCmd{cli: c})
	add(p.Command, "diff", "Show what changed between two scans",
		"Compares the components, their vulnerabilities and the cryptography they use.\n"+
			"A vulnerability can be new because a component changed, or because it was not known before: the cause says which.", &diffCmd{cli: c})

	add(p.Command, "simulate", "Show what would change with other versions of the components",
		"Which vulnerabilities would go away or come, and which steps of the post-quantum plan would become possible.\n"+
			"Without components it suggests the upgrades: for each, the lowest version known to solve it. Nothing is saved.", &simulateCmd{cli: c})

	g := group("search", "Look for something in the last result of every target that you can see, in any project")
	add(g, "component", "Where a component is used", "The option --project does not count. Quote * and < for the shell.", &searchComponentCmd{cli: c})
	add(g, "vulnerability", "Which targets have a vulnerability", "By name, or all those of a --severity or --exploited. The option --project does not count.", &searchVulnerabilityCmd{cli: c})
	add(g, "crypto", "Which targets use an algorithm, a certificate or a key",
		"By name, or by one of the options. The option --project does not count. Quote * for the shell.", &searchCryptoCmd{cli: c})

	add(p.Command, "trust", "Show who trusts whom: shared keys, certificates and who signed them",
		"Joins the certificates and the keys in the last result of every target that you can see, in any project, and says in which\n"+
			"order to replace those that a quantum computer breaks, without breaking who relies on them. The option --project does not count.", &trustCmd{cli: c})

	g = group("scans", "Scans of the project")
	add(g, "list", "List the scans, the newest first", "", &scansListCmd{cli: c})
	add(g, "show", "Show a scan", "", &named{run: c.scansShow})
	add(g, "cancel", "Cancel a scan", "", &named{run: c.scansCancel})
	add(g, "delete", "Delete a finished scan and its reports", "", &named{run: c.scansDelete})

	g = group("project", "Projects")
	add(g, "list", "List the projects you can see", "", &command{c.projectList})
	add(g, "show", "Show a project", "", &named{run: c.projectShow})
	add(g, "create", "Create a project", "", &projectCreateCmd{cli: c})
	add(g, "update", "Change the name or the settings of a project", "The settings not mentioned stay as they are. An empty value removes a list: --exclude=", &projectUpdateCmd{cli: c})
	add(g, "archive", "Make a project read-only", "", &named{run: c.projectArchive("archive")})
	add(g, "unarchive", "Make a project writable again", "", &named{run: c.projectArchive("unarchive")})
	add(g, "delete", "Delete a project, with its scans and credentials", "", &projectDeleteCmd{cli: c})

	g = group("target", "Targets of the project: its repositories and artifacts")
	add(g, "list", "List the targets and their last scan", "", &command{c.targetList})
	add(g, "show", "Show a target", "", &named{run: c.targetShow})
	add(g, "create", "Add a target; a scan adds it by itself if missing", "", &targetCreateCmd{cli: c})
	add(g, "update", "Change the name or the repository of a target", "", &targetUpdateCmd{cli: c})
	add(g, "delete", "Delete a target and its scans", "", &targetDeleteCmd{cli: c})

	g = group("member", "Members of the project")
	add(g, "list", "List the members", "", &command{c.memberList})
	add(g, "set", "Add a member or change the role", "", &memberSetCmd{cli: c})
	add(g, "remove", "Remove a member", "", &named{run: c.memberRemove})
	add(g, "groups", "List the groups with a role on the project", "", &command{c.memberGroups})
	add(g, "set-group", "Give a role on the project to a group", "The groups are those of the identity provider or of the directory of the server.", &memberSetGroupCmd{cli: c})
	add(g, "remove-group", "Remove the role of a group", "", &named{run: c.memberRemoveGroup})

	g = group("key", "API keys of the project")
	add(g, "list", "List the keys", "", &command{c.keyList})
	add(g, "create", "Issue a key; its value is shown only now", "", &keyCreateCmd{cli: c})
	add(g, "rotate", "Replace a key; the old one works for a while", "", &keyRotateCmd{cli: c})
	add(g, "revoke", "Revoke a key at once", "", &named{run: c.keyRevoke})

	g = group("git-credential", "Credentials of the project for private git repositories")
	add(g, "list", "List the credentials", "", &command{c.gitCredentialList})
	add(g, "set", "Set the token for a host, read from the terminal or stdin", "", &gitCredentialSetCmd{cli: c})
	add(g, "remove", "Remove the credential of a host", "", &named{run: c.gitCredentialRemove})

	g = group("policy", "Policies in Rego, of the project and of the server: when a scan is acceptable")
	add(g, "list", "List the policies that the project must respect", "", &policyListCmd{cli: c})
	add(g, "show", "Write a policy", "", &policyNameCmd{cli: c, run: policyShow})
	add(g, "set", "Add or replace a policy",
		"The module has the package chark and the rules deny and warn, which are sets of messages:\n"+
			"  deny contains msg if { ... }\nThe input is the scan, as in the format chark-json.", &policySetCmd{cli: c})
	add(g, "remove", "Remove a policy and its exceptions", "", &policyNameCmd{cli: c, run: policyRemove})
	add(g, "check", "Apply the policies to a scan, or try one on it", "Exits with 1 if a policy denies the scan.", &policyCheckCmd{cli: c})

	g = group("exception", "Violations of a policy that are accepted until a day")
	add(g, "list", "List the exceptions, the expired ones too", "", &command{c.exceptionList})
	add(g, "add", "Accept a violation until a day", "The violation is still shown, but does not fail the check.\nFor a policy of the server add --global.", &exceptionAddCmd{cli: c})
	add(g, "remove", "Remove an exception", "", &named{run: c.exceptionRemove})

	g = group("webhook", "Webhooks of the project: who is told when a target gets new vulnerabilities")
	add(g, "list", "List the webhooks", "", &command{c.webhookList})
	add(g, "set", "Add or change a webhook; the URL is read from the terminal or stdin",
		"The options not given stay as they are. The secret of the signature is shown only when it is created.", &webhookSetCmd{cli: c})
	add(g, "remove", "Remove a webhook", "", &named{run: c.webhookRemove})
	add(g, "test", "Send a trial message", "", &named{run: c.webhookTest})
	add(g, "deliveries", "List the last messages and how their delivery went", "", &named{run: c.webhookDeliveries})

	g = group("vex", "VEX documents: which vulnerabilities do not affect the project, and why")
	add(g, "list", "List the documents", "", &command{c.vexList})
	add(g, "show", "Write a document", "", &named{run: c.vexShow})
	add(g, "set", "Add or replace a document",
		"The format is OpenVEX 0.2.0. It applies to the scans that start later: what it says is not affected\ndoes not count for --fail-on. "+
			"chark report SCAN_ID -f openvex-json writes a document to start from.", &vexSetCmd{cli: c})
	add(g, "remove", "Remove a document", "", &named{run: c.vexRemove})

	g = group("context", "What the code cannot say of its cryptography: what it is for, how long the data must stay secret")
	add(g, "list", "List the documents", "", &command{c.contextList})
	add(g, "show", "Write a document", "", &named{run: c.contextShow})
	add(g, "set", "Add or replace a document",
		"A YAML document with a list of statements: asset, paths, reason and expires, with either purpose (it protects nothing) or lifetime and exposure.\n"+
			"It counts from now in the reports and in the policies, also for the scans already made. It never changes what a profile allows.", &contextSetCmd{cli: c})
	add(g, "remove", "Remove a document", "", &named{run: c.contextRemove})

	g = group("user", "Users of the server")
	add(g, "list", "List the users", "", &command{c.userList})
	add(g, "create", "Create a user; the password is read from the terminal or stdin, unless --oidc or --ldap", "", &userCreateCmd{cli: c})
	add(g, "enable", "Enable a user", "", &named{run: c.userDisabled(false)})
	add(g, "disable", "Disable a user, ending the sessions", "", &named{run: c.userDisabled(true)})
	add(g, "reset-password", "Set a new password for a user, read from the terminal or stdin", "", &named{run: c.userResetPassword})
	add(g, "set-oidc", "Make a user log in with the identity provider, removing the password", "It also forgets the identity recorded at the first login, for who has a new one.", &named{run: c.userSetOIDC})
	add(g, "set-ldap", "Make a user log in with the directory, removing the password", "It also forgets the identity recorded at the first login, for who has a new one.", &named{run: c.userSetLDAP})
	add(g, "set-role", "Give an administrative role, or remove it with none", "", &userSetRoleCmd{cli: c})

	g = group("group", "Groups of the identity provider or of the directory, and their administrative roles")
	add(g, "list", "List the groups with an administrative role", "", &command{c.groupList})
	add(g, "set-role", "Give an administrative role to a group, or remove it with none", "For the roles on a project see chark member set-group.", &groupSetRoleCmd{cli: c})

	add(p.Command, "audit", "Audit events, the newest first", "Events of every project, or of the one given with --project.", &listCmd{run: c.audit})
	g = group("plugin", "Plugins of the server")
	add(g, "list", "List the plugins", "Lists the plugins of the server, their kinds and whether they are active.", &command{c.pluginList})
	g = group("config", "Configuration of this command")
	add(g, "init", "Write a commented chark.yml", "", &configInitCmd{cli: c})
	add(g, "validate", "Check the configuration", "", &command{c.configValidate})
	add(p.Command, "version", "Print the version", "", &command{c.version})
}
