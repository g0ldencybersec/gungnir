# Gungnir
In Norse mythology, Gungnir is the spear of the god Odin. It is known for always hitting the target of the attacker regardless of the attacker's skill.
## Description

Gungnir is a command-line tool written in Go that continuously monitors certificate transparency (CT) logs for newly issued SSL/TLS certificates. Its primary purpose is to aid security researchers and penetration testers in discovering new domains and subdomains as soon as they are issued certificates, allowing for timely security testing.

The tool connects to multiple CT logs and actively watches for new certificate entries. Whenever a new certificate is detected, Gungnir extracts the domains and subdomains present in the certificate's subject alternative names (SANs) and Common Name (CN) and prints them to stdout in real-time.

By running Gungnir continuously, security professionals can stay ahead of the curve and rapidly identify potential attack surfaces as soon as new domains or subdomains become active on the web. This proactive approach enables early reconnaissance, vulnerability scanning, and prompt remediation of any identified issues.

# Key features:

- **Real-time Monitoring:** Actively monitors multiple CT logs for newly issued certificates.
- **Domain Extraction:** Extracts domains and subdomains from certificate subject alternative names and common name.
- **Continuous Output:** Prints discovered domains and subdomains to stdout as they are detected.
- **Customizable Filtering:** Allows filtering output based a text file of root domains.
Gungnir is designed to be a lightweight and efficient tool, making it suitable for running on various platforms, from local machines to cloud instances or containerized environments.

## Installation

```sh
go install github.com/g0ldencybersec/gungnir/cmd/gungnir@latest
```

## Usage
# Options
```sh
Usage of gungnir:
  -debug  Debug CT logs to see if you are keeping up
  -f      Monitor the root domain file for updates and reload it. requires the -r flag
  -j      JSONL output cert info
  -nc     NATs credentials file (optional)
  -ns     NATs subject to publish domains to (requires -nu)
  -nu     NATs URL to publish domains to (requires -ns)
  -o      Directory to store output files (one per hostname, requires -r flag)
  -r      Path to the list of root domains to filter against
  -v      Output go logs (500/429 errors) to command line
```

To run the tool, use a text file of root domains you want to monitor: `roots.txt`. Then, run the `gungnir` module:

```sh
./gungnir -r roots.txt (filtered)
- or -
./gungnir -r roots.txt -f (filtered and following)
- or -
./gungnir (unfiltered)

```

Once the tool starts and initializes, it will print domains to stdout. So feel free to pipe the output into your favorite tool!

## Using Gungnir as a library

Gungnir can be embedded in another Go program. Give it a callback instead of an output flag, run it with a context, and update the root domains whenever you like:

```go
r, err := runner.NewRunner(&runner.Options{
	OnDomain: func(domain string) {
		// Called for every matching name. Names are lowercased, have any
		// leading "*." removed, and recently seen names are skipped.
	},
})
if err != nil {
	log.Fatal(err)
}
r.SetRootDomains([]string{"example.com"})

// Returns once ctx is cancelled and everything has stopped.
r.RunContext(ctx)
```

`SetRootDomains` can be called again at any time while the runner is scanning; the new list takes effect immediately.

## Warranty

The creator(s) of this tool provides no warranty or assurance regarding its performance, dependability, or suitability for any specific purpose.

The tool is furnished on an "as is" basis without any form of warranty, whether express or implied, encompassing, but not limited to, implied warranties of merchantability, fitness for a particular purpose, or non-infringement.

The user assumes full responsibility for employing this tool and does so at their own peril. The creator(s) holds no accountability for any loss, damage, or expenses sustained by the user or any third party due to the utilization of this tool, whether in a direct or indirect manner.

Moreover, the creator(s) explicitly renounces any liability or responsibility for the accuracy, substance, or availability of information acquired through the use of this tool, as well as for any harm inflicted by viruses, malware, or other malicious components that may infiltrate the user's system as a result of employing this tool.

By utilizing this tool, the user acknowledges that they have perused and understood this warranty declaration and agree to undertake all risks linked to its utilization.

## License

This project is licensed under the MIT License - see the [LICENSE.md](LICENSE.md) for details.

## Contact

For assistance, use the Issues tab. If I do not respond within 7 days, please reach out to me here.

- [Gunnar Andrews](https://twitter.com/G0LDEN_infosec)
