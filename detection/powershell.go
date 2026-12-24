package detection

import (
	"strings"
	"unicode/utf8"
)

type powershellParameter struct {
	name      string
	spellings []parameterSpelling
	takesArg  bool
	endsHost  bool
}

type parameterSpelling struct {
	full     string
	shortest string
}

var powershellParameters = []powershellParameter{
	{name: "EncodedCommand", spellings: []parameterSpelling{{"encodedcommand", "e"}, {"ec", "ec"}}, takesArg: true},
	{name: "Command", spellings: []parameterSpelling{{"command", "c"}}, endsHost: true},
	{name: "CommandWithArgs", spellings: []parameterSpelling{{"commandwithargs", "commandwithargs"}, {"cwa", "cwa"}}, endsHost: true},
	{name: "File", spellings: []parameterSpelling{{"file", "f"}}, endsHost: true},
	{name: "ExecutionPolicy", spellings: []parameterSpelling{{"executionpolicy", "ex"}, {"ep", "ep"}}, takesArg: true},
	{name: "WindowStyle", spellings: []parameterSpelling{{"windowstyle", "w"}}, takesArg: true},
	{name: "NoProfile", spellings: []parameterSpelling{{"noprofile", "nop"}}},
	{name: "NoLogo", spellings: []parameterSpelling{{"nologo", "nol"}}},
	{name: "NoExit", spellings: []parameterSpelling{{"noexit", "noe"}}},
	{name: "NonInteractive", spellings: []parameterSpelling{{"noninteractive", "noni"}}},
	{name: "EncodedArguments", spellings: []parameterSpelling{{"encodedarguments", "encodeda"}, {"ea", "ea"}}, takesArg: true},
	{name: "InputFormat", spellings: []parameterSpelling{{"inputformat", "inp"}, {"if", "if"}}, takesArg: true},
	{name: "OutputFormat", spellings: []parameterSpelling{{"outputformat", "o"}, {"of", "of"}}, takesArg: true},
	{name: "WorkingDirectory", spellings: []parameterSpelling{{"workingdirectory", "wo"}, {"wd", "wd"}}, takesArg: true},
	{name: "ConfigurationName", spellings: []parameterSpelling{{"configurationname", "config"}}, takesArg: true},
	{name: "ConfigurationFile", spellings: []parameterSpelling{{"configurationfile", "configurationfile"}}, takesArg: true},
	{name: "CustomPipeName", spellings: []parameterSpelling{{"custompipename", "cus"}}, takesArg: true},
	{name: "SettingsFile", spellings: []parameterSpelling{{"settingsfile", "settings"}}, takesArg: true},
	{name: "PSConsoleFile", spellings: []parameterSpelling{{"psconsolefile", "p"}}, takesArg: true},
	{name: "Version", spellings: []parameterSpelling{{"version", "v"}}, takesArg: true},
}

func isPowerShellParameter(name string) bool {
	for _, parameter := range powershellParameters {
		if parameter.name == name {
			return true
		}
	}
	return false
}

func powershellHostParameters(commandLine string) map[string]string {
	written := map[string]string{}
	arguments := withoutPowerShellExecutable(splitWindowsArguments(commandLine))
	for i := 0; i < len(arguments); i++ {
		key, isSwitch := switchKey(arguments[i])
		if !isSwitch {
			break
		}
		parameter, known := resolvePowerShellParameter(key)
		if !known {
			continue
		}
		if _, seen := written[parameter.name]; !seen {
			written[parameter.name] = arguments[i]
		}
		if parameter.endsHost {
			break
		}
		if parameter.takesArg {
			i++
		}
	}
	return written
}

func resolvePowerShellParameter(key string) (powershellParameter, bool) {
	for _, parameter := range powershellParameters {
		for _, spelling := range parameter.spellings {
			if len(key) >= len(spelling.shortest) && strings.HasPrefix(spelling.full, key) {
				return parameter, true
			}
		}
	}
	return powershellParameter{}, false
}

func switchKey(argument string) (string, bool) {
	first, size := utf8.DecodeRuneInString(argument)
	if first != '/' && !isDash(first) {
		return "", false
	}
	key := argument[size:]
	if second, size := utf8.DecodeRuneInString(key); isDash(first) && isDash(second) {
		key = key[size:]
	}
	return strings.ToLower(key), true
}

func isDash(r rune) bool {
	return r == '-' || r == '\u2013' || r == '\u2014' || r == '\u2015'
}

func withoutPowerShellExecutable(arguments []string) []string {
	for i, argument := range arguments {
		if _, isSwitch := switchKey(argument); isSwitch {
			break
		}
		base := strings.ToLower(argument[strings.LastIndexAny(argument, `\/`)+1:])
		switch strings.TrimSuffix(base, ".exe") {
		case "powershell", "pwsh":
			return arguments[i+1:]
		}
	}
	return arguments
}

func splitWindowsArguments(commandLine string) []string {
	var arguments []string
	var current strings.Builder
	quoted, started, backslashes := false, false, 0
	flushBackslashes := func(count int) {
		current.WriteString(strings.Repeat(`\`, count))
		backslashes = 0
	}
	for _, r := range commandLine {
		switch {
		case r == '\\':
			backslashes++
			started = true
		case r == '"':
			literal := backslashes%2 == 1
			flushBackslashes(backslashes / 2)
			if literal {
				current.WriteRune(r)
			} else {
				quoted = !quoted
			}
			started = true
		case (r == ' ' || r == '\t') && !quoted:
			flushBackslashes(backslashes)
			if started {
				arguments = append(arguments, current.String())
			}
			current.Reset()
			started = false
		default:
			flushBackslashes(backslashes)
			current.WriteRune(r)
			started = true
		}
	}
	flushBackslashes(backslashes)
	if started {
		arguments = append(arguments, current.String())
	}
	return arguments
}
