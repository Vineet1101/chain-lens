use clap::{Parser, Subcommand};
use std::fs;
use std::process;

use chain_lens::analyzer;
use chain_lens::block;
use chain_lens::server;
use chain_lens::types::ErrorReport;

#[derive(Parser)]
#[command(name = "chain-lens")]
#[command(about = "Bitcoin transaction and block analyzer")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze a single transaction fixture
    Analyze {
        /// Path to the fixture JSON file
        fixture: String,
    },
    /// Analyze a block file
    AnalyzeBlock {
        /// Path to the blk*.dat file
        blk_file: String,
        /// Path to the rev*.dat file
        rev_file: String,
        /// Path to the xor.dat file
        xor_file: String,
    },
    /// Start the web server
    Serve {
        /// Port to listen on
        #[arg(long, default_value = "3000")]
        port: u16,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Analyze { fixture } => {
            run_analyze(&fixture);
        }
        Commands::AnalyzeBlock {
            blk_file,
            rev_file,
            xor_file,
        } => {
            run_analyze_block(&blk_file, &rev_file, &xor_file);
        }
        Commands::Serve { port } => {
            run_server(port);
        }
    }
}

fn run_analyze(fixture_path: &str) {
    let fixture_json = match fs::read_to_string(fixture_path) {
        Ok(content) => content,
        Err(e) => {
            let err = ErrorReport::new("FILE_READ_ERROR", &format!("Cannot read fixture: {}", e));
            println!("{}", serde_json::to_string_pretty(&err).unwrap());
            process::exit(1);
        }
    };

    match analyzer::analyze_transaction(&fixture_json) {
        Ok(report) => {
            let json_output = serde_json::to_string_pretty(&report).unwrap();

            // Write to out/<txid>.json
            fs::create_dir_all("out").ok();
            let out_path = format!("out/{}.json", report.txid);
            if let Err(e) = fs::write(&out_path, &json_output) {
                eprintln!("Warning: Could not write to {}: {}", out_path, e);
            }

            // Print to stdout
            println!("{}", json_output);
        }
        Err(error) => {
            println!("{}", serde_json::to_string_pretty(&error).unwrap());
            process::exit(1);
        }
    }
}

fn run_analyze_block(blk_path: &str, rev_path: &str, xor_path: &str) {
    let blk_data = match fs::read(blk_path) {
        Ok(data) => data,
        Err(e) => {
            let err = ErrorReport::new("FILE_READ_ERROR", &format!("Cannot read blk file: {}", e));
            println!("{}", serde_json::to_string_pretty(&err).unwrap());
            process::exit(1);
        }
    };

    let rev_data = match fs::read(rev_path) {
        Ok(data) => data,
        Err(e) => {
            let err = ErrorReport::new("FILE_READ_ERROR", &format!("Cannot read rev file: {}", e));
            println!("{}", serde_json::to_string_pretty(&err).unwrap());
            process::exit(1);
        }
    };

    let xor_key = match fs::read(xor_path) {
        Ok(data) => data,
        Err(e) => {
            let err = ErrorReport::new("FILE_READ_ERROR", &format!("Cannot read xor file: {}", e));
            println!("{}", serde_json::to_string_pretty(&err).unwrap());
            process::exit(1);
        }
    };

    match block::parse_block_file(&blk_data, &rev_data, &xor_key) {
        Ok(reports) => {
            fs::create_dir_all("out").ok();
            for report in &reports {
                let json_output = serde_json::to_string_pretty(&report).unwrap();
                let out_path = format!("out/{}.json", report.block_header.block_hash);
                if let Err(e) = fs::write(&out_path, &json_output) {
                    eprintln!("Warning: Could not write to {}: {}", out_path, e);
                }
            }
        }
        Err(error) => {
            println!("{}", serde_json::to_string_pretty(&error).unwrap());
            process::exit(1);
        }
    }
}

fn run_server(port: u16) {
    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
    rt.block_on(server::start_server(port));
}
