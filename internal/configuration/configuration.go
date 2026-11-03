package configuration

import (
	"fmt"
	"os"
	"strings"

	"github.com/KaiserWerk/CertMaker/internal/helper"
	"gopkg.in/yaml.v2"
)

type (
	// AppConfig represents the Go type of a configuration file
	AppConfig struct {
		App        App              `yaml:"app"`
		Database   DB               `yaml:"database"`
		StorageBox StorageBoxConfig `yaml:"storagebox"`
	}
	App struct {
		BindAddress string `yaml:"bind_address"`
		ServerHost  string `yaml:"server_host"`
		LogDir      string `yaml:"log_dir"`
	}
	DB struct {
		Driver string `yaml:"driver"`
		DSN    string `yaml:"dsn"`
	}
	StorageBoxConfig struct {
		Username string `yaml:"username"`
		Password string `yaml:"password"`
		Host     string `yaml:"host"`
	}
)

// Setup makes sure the configuration file and serial
// number file exist. If not, they are created with sensible defaults.
//
// Returns *AppConfig on success.
func Setup(file string) (*AppConfig, bool, error) {
	var created bool

	if !helper.DoesFileExist(file) {
		exampleConfig := AppConfig{
			App: App{
				BindAddress: "0.0.0.0:8880",
				ServerHost:  "http://localhost:8880",
				LogDir:      "./logs",
			},
			Database: DB{
				Driver: "mysql",
				DSN:    "user:password@tcp(localhost:3306)/dbname?parseTime=true&charset=utf8",
			},
			StorageBox: StorageBoxConfig{
				Username: "username",
				Password: "password",
				Host:     "host",
			},
		}

		cont, err := yaml.Marshal(exampleConfig)
		if err != nil {
			return nil, false, fmt.Errorf("could not marshal example config: %s", err.Error())
		}

		err = os.WriteFile(file, cont, 0o600)
		if err != nil {
			return nil, false, fmt.Errorf("could not create config file '%s': %s", file, err.Error())
		}

		created = true
	}

	cont, err := os.ReadFile(file)
	if err != nil {
		return nil, created, err
	}

	var cfg AppConfig
	err = yaml.Unmarshal(cont, &cfg)
	if err != nil {
		return nil, created, err
	}
	if err := applyEnvOverrides(&cfg); err != nil {
		return nil, created, err
	}

	return &cfg, created, nil
}

func applyEnvOverrides(cfg *AppConfig) error {
	if driver, ok := lookupNonEmptyEnv("DB_DRIVER"); ok {
		cfg.Database.Driver = driver
	}

	if dsn, ok := lookupNonEmptyEnv("DB_DSN"); ok {
		cfg.Database.DSN = dsn
		return nil
	}

	mysqlEnvVars := []string{"DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME"}
	mysqlEnvGiven := false
	for _, envVar := range mysqlEnvVars {
		if _, ok := lookupNonEmptyEnv(envVar); ok {
			mysqlEnvGiven = true
			break
		}
	}
	if !mysqlEnvGiven {
		return nil
	}

	host, hostGiven := lookupNonEmptyEnv("DB_HOST")
	user, userGiven := lookupNonEmptyEnv("DB_USER")
	password, passwordGiven := lookupNonEmptyEnv("DB_PASSWORD")
	dbName, dbNameGiven := lookupNonEmptyEnv("DB_NAME")

	missing := make([]string, 0, 4)
	if !hostGiven {
		missing = append(missing, "DB_HOST")
	}
	if !userGiven {
		missing = append(missing, "DB_USER")
	}
	if !passwordGiven {
		missing = append(missing, "DB_PASSWORD")
	}
	if !dbNameGiven {
		missing = append(missing, "DB_NAME")
	}
	if len(missing) > 0 {
		return fmt.Errorf("incomplete mysql environment override, missing: %s", strings.Join(missing, ", "))
	}

	port := "3306"
	if envPort, ok := lookupNonEmptyEnv("DB_PORT"); ok {
		port = envPort
	}

	params := "parseTime=true&charset=utf8"
	if envParams, ok := lookupNonEmptyEnv("DB_PARAMS"); ok {
		params = envParams
	}

	if cfg.Database.Driver == "" {
		cfg.Database.Driver = "mysql"
	}

	cfg.Database.DSN = fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?%s", user, password, host, port, dbName, params)
	return nil
}

func lookupNonEmptyEnv(key string) (string, bool) {
	value, found := os.LookupEnv(key)
	if !found {
		return "", false
	}

	trimmedValue := strings.TrimSpace(value)
	if trimmedValue == "" {
		return "", false
	}

	return trimmedValue, true
}
