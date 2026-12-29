package scan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
)

// scanGoAST parses Go source via stdlib go/parser + go/ast to eliminate false positives inside
// comments, multi-line strings, regex rule literals, and dead documentation text while capturing
// real imports, multi-line call expressions (such as rsa.GenerateKey(..., 1024)), and TLS constants.
func scanGoAST(path, rel string, raw []byte, owners []codeOwnerRule, activeRules []rule) ([]contracts.CBOMComponent, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, raw, parser.ParseComments)
	if err != nil {
		return nil, false
	}

	rawLines := strings.Split(string(raw), "\n")
	ignoredLine := func(lineNo int) bool {
		if lineNo < 1 || lineNo > len(rawLines) {
			return false
		}
		return strings.Contains(rawLines[lineNo-1], "openpqc:ignore")
	}

	owner := matchOwner(rel, owners)
	// Per-line recorded snippets & emitted rule keys (prevent duplicates on same line).
	type matchKey struct {
		line   int
		ruleID string
	}
	seen := map[matchKey]bool{}
	var out []contracts.CBOMComponent

	emit := func(lineNo int, r rule) {
		if ignoredLine(lineNo) {
			return
		}
		k := matchKey{line: lineNo, ruleID: r.ID}
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, contracts.CBOMComponent{
			Type: "cryptographic-asset",
			Name: r.Name,
			CryptoProperties: &contracts.CryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &contracts.AlgorithmProperties{
					Primitive:              r.Primitive,
					ParameterSetIdentifier: r.ParamSet,
					Curve:                  r.Curve,
					ClassicalSecurityLevel: r.ClassicalSL,
					NistQuantumSecurityLvl: r.QuantumSL,
				},
			},
			Evidence: &contracts.ComponentEvid{
				Occurrences: []contracts.Occurrence{{Location: rel, Line: lineNo}},
			},
			Properties: []contracts.Property{
				{Name: "openpqc:source", Value: "go"},
				{Name: "openpqc:ruleId", Value: r.ID},
				{Name: "openpqc:family", Value: r.Family},
				{Name: "openpqc:quantumRisk", Value: r.Risk},
				{Name: "openpqc:confidence", Value: fmt.Sprintf("%.2f", r.Confidence)},
				{Name: "openpqc:owner", Value: owner},
				{Name: "openpqc:remediation", Value: r.Remediation},
			},
		})
	}

	ruleByID := map[string]rule{}
	var customRules []rule
	for _, r := range activeRules {
		ruleByID[r.ID] = r
		if r.Custom {
			customRules = append(customRules, r)
		}
	}

	// Track multi-line rsa.GenerateKey(..., bits) calls so we do not double-emit CR-RSA on the same line.
	rsa1024Lines := map[int]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok || pkgIdent.Name != "rsa" || sel.Sel.Name != "GenerateKey" || len(call.Args) < 2 {
			return true
		}
		if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.INT {
			if bits, convErr := strconv.Atoi(lit.Value); convErr == nil && bits > 0 && bits <= 1024 {
				line := fset.Position(call.Pos()).Line
				rsa1024Lines[line] = true
				if r, ok := ruleByID["CR-RSA-1024"]; ok {
					emit(line, r)
				}
			}
		}
		return true
	})

	// 1. Inspect ImportSpecs directly (`import "crypto/md5"`, `import "crypto/mlkem"`, etc.).
	for _, imp := range file.Imports {
		importPath, unqErr := strconv.Unquote(imp.Path.Value)
		if unqErr != nil {
			continue
		}
		line := fset.Position(imp.Pos()).Line
		for _, r := range activeRules {
			if r.ID == "CR-SSH-CONFIG" || (len(r.Languages) > 0 && !r.Languages["go"]) {
				continue
			}
			if r.Pattern.MatchString(importPath) {
				emit(line, r)
			}
		}
	}

	// Track SelectorExpr lines already matched as hybrid TLS so we don't also flag CR-TLS-13 on the same line.
	hybridLines := map[int]bool{}

	// 2. Inspect AST SelectorExprs (pkg.Symbol such as md5.Sum, rsa.GenerateKey, mlkem.GenerateKey768, tls.VersionTLS12, tls.X25519MLKEM768)
	// and string literals only inside variable assignments / struct fields (for custom org rules).
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			pkg, ok := node.X.(*ast.Ident)
			if !ok {
				return true
			}
			expr := pkg.Name + "." + node.Sel.Name
			line := fset.Position(node.Pos()).Line
			// Match canonical TLS constants explicitly via AST so cfg.MinVersion = tls.VersionTLS12 works regardless of formatting.
			if pkg.Name == "tls" {
				switch node.Sel.Name {
				case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
					hybridLines[line] = true
					if r, ok := ruleByID["CR-HYBRID-TLS"]; ok {
						emit(line, r)
					}
					return true
				case "VersionTLS10", "VersionTLS11", "VersionTLS12":
					if r, ok := ruleByID["CR-TLS-LEGACY"]; ok {
						emit(line, r)
					}
					return true
				case "VersionTLS13":
					if !hybridLines[line] {
						if r, ok := ruleByID["CR-TLS-13"]; ok {
							emit(line, r)
						}
					}
					return true
				}
			}
			for _, r := range activeRules {
				if r.ID == "CR-SSH-CONFIG" || (len(r.Languages) > 0 && !r.Languages["go"]) {
					continue
				}
				if r.ID == "CR-RSA" && rsa1024Lines[line] {
					continue
				}
				if r.Pattern.MatchString(expr) {
					emit(line, r)
				}
			}
		case *ast.BasicLit:
			if node.Kind != token.STRING || len(customRules) == 0 {
				return true
			}
			val, unqErr := strconv.Unquote(node.Value)
			if unqErr != nil {
				return true
			}
			line := fset.Position(node.Pos()).Line
			for _, r := range customRules {
				if len(r.Languages) > 0 && !r.Languages["go"] {
					continue
				}
				if r.Pattern.MatchString(val) {
					emit(line, r)
				}
			}
		}
		return true
	})

	// Suppress CR-RSA on the same line if CR-RSA-1024 was emitted via CallExpr.
	if len(rsa1024Lines) > 0 {
		filtered := out[:0]
		for _, c := range out {
			line := 0
			if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
				line = c.Evidence.Occurrences[0].Line
			}
			if rsa1024Lines[line] && contracts.GetProperty(c.Properties, "openpqc:ruleId") == "CR-RSA" {
				continue
			}
			filtered = append(filtered, c)
		}
		out = filtered
	}
	return out, true
}

func checkPrivateHeader(raw []byte) bool {
	if len(raw) > 256 {
		raw = raw[:256]
	}
	return strings.Contains(string(raw), "PRIVATE KEY-----")
}
