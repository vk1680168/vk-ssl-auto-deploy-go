package service

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

// Keep source snapshots and include ownership alongside the parsed directives
// so certificate mapping checks and deployment use the same Nginx syntax.
type nginxConfigSource struct {
	file  string
	lines []string
}

type nginxCertificateScan struct {
	references   []nginxCertificateReference
	err          error
	parseErr     error
	sources      map[string]string
	configDir    string
	httpDefaults []nginxMappingDirective
}

type nginxCertificateReference struct {
	ownerKey    string // Empty for inherited directives or blocks omitted by the UI parser.
	description string
	directive   string
	value       string
}

type nginxMappingDirective struct {
	args       []string
	terminator byte
	line       int
	endLine    int
	start      int // Byte offsets in the original source, excluding surrounding whitespace.
	end        int
	blockEnd   int
}

func nginxConfigPathKey(name string) string {
	name = filepath.Clean(name)
	if runtime.GOOS == "windows" {
		name = strings.ToLower(name)
	}
	return name
}

func scanNginxCertificateReferences(sources []nginxConfigSource, blocks []NginxServerBlock) *nginxCertificateScan {
	result := &nginxCertificateScan{sources: make(map[string]string)}
	if len(sources) == 0 {
		result.err = fmt.Errorf("缺少 nginx -T 配置文件信息")
		return result
	}
	result.configDir = filepath.Dir(sources[0].file)
	for _, source := range sources {
		result.sources[nginxConfigPathKey(source.file)] = strings.Join(source.lines, "\n")
	}
	files := make(map[string][]nginxMappingDirective, len(sources))
	for _, source := range sources {
		directives, err := parseNginxMappingDirectives(strings.Join(source.lines, "\n"))
		if err != nil {
			result.err = fmt.Errorf("%s: %w", source.file, err)
			result.parseErr = result.err
			return result
		}
		key := nginxConfigPathKey(source.file)
		if _, exists := files[key]; exists {
			result.err = fmt.Errorf("配置文件重复: %s", source.file)
			return result
		}
		files[key] = directives
	}

	// Only exclude a selected physical server block if both boundaries agree.
	// Includes inherit that ownership; shared includes are visited for each owner.
	owners := make(map[string]NginxServerBlock, len(blocks))
	for _, block := range blocks {
		owners[fmt.Sprintf("%s:%d:%d", nginxConfigPathKey(block.ConfigFile), block.sourceStart, block.sourceEnd)] = block
	}
	type scope struct {
		ownerKey    string
		description string
		serverLevel bool
		httpLevel   bool
	}
	active := make(map[string]bool)
	visited := make(map[string]bool)
	// Relative include paths use the main config directory, even inside an include.
	configDir := filepath.Dir(sources[0].file)
	var visit func(string, scope, int) error
	visit = func(file string, current scope, depth int) error {
		if active[file] || depth > 64 {
			return fmt.Errorf("include 循环或嵌套过深: %s", file)
		}
		active[file], visited[file] = true, true
		defer delete(active, file)
		var stack []scope
		for _, directive := range files[file] {
			if directive.terminator == '}' {
				current = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				continue
			}
			name := directive.args[0]
			if directive.terminator == '{' {
				stack = append(stack, current)
				current.serverLevel = false
				current.httpLevel = name == "http"
				if name == "server" {
					current = scope{description: fmt.Sprintf("配置 %s:%d", file, directive.line), serverLevel: true}
					if block, ok := owners[fmt.Sprintf("%s:%d:%d", file, directive.start, directive.blockEnd)]; ok {
						current.ownerKey = serverBlockKey(block)
						current.description = fmt.Sprintf("未选中站点 %s（%s #%d）", strings.Join(block.ServerNames, ", "), block.ConfigFile, block.ServerIndex)
					}
				}
				continue
			}
			if current.httpLevel && name != "include" {
				result.httpDefaults = append(result.httpDefaults, directive)
			}
			switch name {
			case "include":
				if len(directive.args) != 2 || strings.Contains(directive.args[1], "$") {
					return fmt.Errorf("无法解析 include: %s:%d", file, directive.line)
				}
				pattern := directive.args[1]
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(configDir, pattern)
				}
				pattern = nginxConfigPathKey(pattern)
				// libc glob and filepath.Match differ on character classes and on
				// '?' for multibyte names in some locales. Only expand '*' patterns;
				// an incorrect empty match could hide another owner of a shared file.
				if strings.ContainsAny(pattern, "[?") {
					return fmt.Errorf("无法确认 include 通配符的匹配结果（仅支持 *）: %s", pattern)
				}
				if !strings.Contains(pattern, "*") {
					if _, exists := files[pattern]; !exists {
						return fmt.Errorf("nginx -T 中缺少 include 文件: %s", pattern)
					}
					if err := visit(pattern, current, depth+1); err != nil {
						return err
					}
					continue
				}
				// Read only the dump snapshot. An unmatched wildcard is valid nginx config.
				for _, source := range sources {
					candidate := nginxConfigPathKey(source.file)
					matched, err := filepath.Match(pattern, candidate)
					if err != nil {
						return fmt.Errorf("无法解析 include 通配符 %s: %w", pattern, err)
					}
					if matched {
						if err := visit(candidate, current, depth+1); err != nil {
							return err
						}
					}
				}
			case "root", "ssl_certificate", "ssl_certificate_key":
				if len(directive.args) != 2 || directive.args[1] == "" {
					return fmt.Errorf("无法解析 %s: %s:%d", name, file, directive.line)
				}
				if name == "root" && current.ownerKey != "" && !current.serverLevel {
					continue
				}
				result.references = append(result.references, nginxCertificateReference{
					ownerKey: current.ownerKey, description: current.description,
					directive: name, value: directive.args[1],
				})
			}
		}
		return nil
	}
	// Also inspect unconnected dump fragments, rather than silently dropping them.
	for _, source := range sources {
		file := nginxConfigPathKey(source.file)
		if !visited[file] {
			if err := visit(file, scope{description: "配置 " + source.file}, 0); err != nil {
				result.err = err
				break
			}
		}
	}
	return result
}

// Tokenize directive boundaries instead of matching prefixes on individual
// lines. Keep quoted/comment braces out of the nesting stack, and decode nginx's
// supported escapes so path comparison uses the value nginx actually reads.
func parseNginxMappingDirectives(content string) ([]nginxMappingDirective, error) {
	var result []nginxMappingDirective
	var args []string
	var word []byte
	var stack []int
	line, startLine, startOffset := 1, 1, 0
	var quote byte
	inWord, afterQuote, comment := false, false, false
	flush := func() {
		if inWord {
			args = append(args, string(word))
			word = nil
			inWord = false
		}
	}
	finish := func(end byte, offset int) error {
		flush()
		if end == '}' {
			if len(args) != 0 || len(stack) == 0 {
				return fmt.Errorf("第 %d 行存在无法解析的块结尾", line)
			}
			result[stack[len(stack)-1]].endLine = line
			result[stack[len(stack)-1]].blockEnd = offset + 1
			stack = stack[:len(stack)-1]
		} else if len(args) == 0 {
			return fmt.Errorf("第 %d 行缺少指令名", line)
		}
		if end == '{' {
			if len(stack) >= 128 {
				return fmt.Errorf("第 %d 行配置块嵌套过深", line)
			}
			stack = append(stack, len(result))
		}
		result = append(result, nginxMappingDirective{args: args, terminator: end, line: startLine, start: startOffset, end: offset + 1})
		args = nil
		return nil
	}
	for i := 0; i < len(content); i++ {
		c := content[i]
		if c == '\n' {
			line++
			comment = false
		}
		if comment {
			continue
		}
		space := c == ' ' || c == '\t' || c == '\r' || c == '\n'
		if afterQuote {
			afterQuote = false
			if space {
				continue
			}
			if c != ';' && c != '{' && c != ')' {
				return nil, fmt.Errorf("第 %d 行引号后缺少分隔符", line)
			}
		}
		if quote == 0 && !inWord {
			if space {
				continue
			}
			if c == '#' {
				comment = true
				continue
			}
			if c == ';' || c == '{' || c == '}' {
				if err := finish(c, i); err != nil {
					return nil, err
				}
				continue
			}
			if len(args) == 0 {
				startLine = line
				startOffset = i
			}
			inWord = true
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
		}
		if c == '\\' {
			i++
			if i >= len(content) {
				return nil, fmt.Errorf("第 %d 行转义符不完整", line)
			}
			next := content[i]
			switch next {
			case 'n':
				word = append(word, '\n')
			case 'r':
				word = append(word, '\r')
			case 't':
				word = append(word, '\t')
			case '\\', '"', '\'':
				word = append(word, next)
			default:
				word = append(word, '\\', next)
			}
			if next == '\n' {
				line++
			}
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
				flush()
				afterQuote = true
			} else {
				word = append(word, c)
			}
			continue
		}
		if space {
			flush()
			continue
		}
		if c == ';' || (c == '{' && (len(word) == 0 || word[len(word)-1] != '$')) {
			if err := finish(c, i); err != nil {
				return nil, err
			}
			continue
		}
		word = append(word, c)
	}
	if quote != 0 || inWord || len(args) != 0 || len(stack) != 0 {
		return nil, fmt.Errorf("第 %d 行配置未完整结束", line)
	}
	return result, nil
}
