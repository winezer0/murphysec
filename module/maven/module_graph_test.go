package maven

import "testing"

func TestMavenManagedMySQLProtobufEdge(t *testing.T) {
	protobuf := func(version string) string {
		return `<dependency><groupId>com.google.protobuf</groupId><artifactId>protobuf-java</artifactId><version>` + version + `</version></dependency>`
	}
	mysql := `<dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.4.0</version></dependency>`
	tree := mediationTree(t, `<dependencyManagement><dependencies>`+protobuf("3.25.5")+`</dependencies></dependencyManagement><dependencies>`+mysql+`</dependencies>`,
		`<groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.4.0</version><dependencies>`+protobuf("3.25.1")+`</dependencies>`,
		`<groupId>com.google.protobuf</groupId><artifactId>protobuf-java</artifactId><version>3.25.5</version>`)
	if len(tree.Children) != 1 || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].Version != "3.25.5" {
		t.Fatalf("MySQL must retain its managed protobuf edge: %+v", tree)
	}
}

func TestMavenBOMDoesNotMergeIntoExistingManagement(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		t.Run(map[bool]string{true: "explicit version", false: "first BOM wins"}[explicit], func(t *testing.T) {
			mysql := `<dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.4.0</version></dependency>`
			excluded := `<dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>9.0.0</version><scope>provided</scope><optional>true</optional><exclusions><exclusion><groupId>com.google.protobuf</groupId><artifactId>protobuf-java</artifactId></exclusion></exclusions></dependency>`
			bom := func(name string) string { return fixtureDependency(name, "1", `<type>pom</type><scope>import</scope>`) }
			management := bom("first") + bom("second")
			if explicit {
				management = mysql + bom("second")
			}
			tree := mediationTree(t, `<dependencyManagement><dependencies>`+management+`</dependencies></dependencyManagement><dependencies><dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId></dependency></dependencies>`,
				fixturePom("first", "1", `<dependencyManagement><dependencies>`+mysql+`</dependencies></dependencyManagement>`),
				fixturePom("second", "1", `<dependencyManagement><dependencies>`+excluded+`</dependencies></dependencyManagement>`),
				`<groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.4.0</version><dependencies><dependency><groupId>com.google.protobuf</groupId><artifactId>protobuf-java</artifactId><version>3.25.1</version></dependency></dependencies>`,
				`<groupId>com.google.protobuf</groupId><artifactId>protobuf-java</artifactId><version>3.25.1</version>`)
			if len(tree.Children) != 1 {
				t.Fatalf("missing MySQL: %+v", tree)
			}
			mysqlNode := tree.Children[0]
			if mysqlNode.Version != "8.4.0" || mysqlNode.Scope != scopeCompile || mysqlNode.Optional || len(mysqlNode.Children) != 1 || mysqlNode.Children[0].Name() != "com.google.protobuf:protobuf-java" {
				t.Fatalf("later BOM altered the winning management entry: %+v", mysqlNode)
			}
		})
	}
}
