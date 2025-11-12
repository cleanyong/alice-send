use clap::Parser;
use num_bigint::{BigUint, RandBigInt};
use num_traits::{One, Zero};
use rand::rngs::OsRng;

const P_DEC: &str = "28766814515305344925135327846265618912664117797851731587904878015462803249977235941249703516789944091749898600299383135916258394165277154746850690924885409374613186677403293002561212823872134794612885736588353062665100257458192024578240831157340603512117881798371957928710301007355966949768954314381974229634562328230946414283068159460377595218094419073047560165707147374992696155554785175464279458669266476082782086850251603744388440411967541655962957589131628215119151589278605243618074656948031279999629258824412353704611067503482710930591891408577064246882098497237368756242458991599578221980723033002346183986743";
const Q_DEC: &str = "14383407257652672462567663923132809456332058898925865793952439007731401624988617970624851758394972045874949300149691567958129197082638577373425345462442704687306593338701646501280606411936067397306442868294176531332550128729096012289120415578670301756058940899185978964355150503677983474884477157190987114817281164115473207141534079730188797609047209536523780082853573687496348077777392587732139729334633238041391043425125801872194220205983770827981478794565814107559575794639302621809037328474015639999814629412206176852305533751741355465295945704288532123441049248618684378121229495799789110990361516501173091993371";
const G_DEC: &str = "4"; // generator found for subgroup of order q

#[derive(Parser, Debug)]
#[command(
    name = "alice-send",
    about = "Generate Alice's Diffie-Hellman key pair and optionally derive the shared secret",
    disable_help_subcommand = true
)]
struct Args {
    /// Existing private key x (decimal). If omitted, a fresh key in [1, q-1] is generated.
    #[arg(long = "private", value_name = "DECIMAL")]
    private: Option<String>,

    /// Bob's public key B (decimal). When provided, shared secret is computed using Alice's private key.
    #[arg(long = "bob-public", value_name = "DECIMAL")]
    bob_public: Option<String>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse();
    let params = DhParams::default();

    let private = match &args.private {
        Some(value) => parse_decimal("private", value)?,
        None => {
            let x = gen_privkey_uniform(&params.q);
            println!("Generated new private key (decimal):\n{}\n", x);
            x
        }
    };
    validate_private_in_range(&private, &params.q)?;

    println!("Alice private key (decimal):\n{}\n", private);
    println!("Alice private key (hex):\n0x{}\n", private.to_str_radix(16));

    let public = params.g.modpow(&private, &params.p);

    println!("Alice public key (decimal):\n{}\n", public);
    println!("Alice public key (hex):\n0x{}\n", public.to_str_radix(16));

    println!("Remember to copy the private key safely – you'll need it later using --private.");

    if let Some(ref bob_pub_str) = args.bob_public {
        let bob_public = parse_decimal("bob_public", bob_pub_str)?;
        validate_public(&bob_public, &params)?;
        let shared = bob_public.modpow(&private, &params.p);
        println!("Shared secret (decimal):\n{}\n", shared);
        println!("Shared secret (hex):\n0x{}\n", shared.to_str_radix(16));
    } else {
        println!(
            "To derive the shared secret once Bob replies, rerun with --private <x> --bob-public <B>."
        );
    }

    Ok(())
}

fn parse_decimal(label: &str, value: &str) -> Result<BigUint, String> {
    BigUint::parse_bytes(value.trim().as_bytes(), 10)
        .ok_or_else(|| format!("failed to parse {} as decimal BigUint", label))
}

fn validate_private_in_range(private: &BigUint, q: &BigUint) -> Result<(), String> {
    if private.is_zero() || private >= q {
        return Err(format!("private key must be in [1, q-1]; got {}", private));
    }
    Ok(())
}

fn validate_public(public: &BigUint, params: &DhParams) -> Result<(), String> {
    if public.is_zero() || public >= &params.p {
        return Err("public key must be in [1, p-1]".into());
    }
    // Optional subgroup membership check: g^(q) == 1 mod p
    let one = BigUint::one();
    if public.modpow(&params.q, &params.p) != one {
        return Err("public key is not in the expected subgroup".into());
    }
    Ok(())
}

fn gen_privkey_uniform(q: &BigUint) -> BigUint {
    assert!(q > &BigUint::one(), "q must be > 1");
    let mut rng = OsRng;
    loop {
        let candidate = rng.gen_biguint_below(q);
        if candidate.is_zero() {
            continue;
        }
        return candidate;
    }
}

struct DhParams {
    p: BigUint,
    q: BigUint,
    g: BigUint,
}

impl Default for DhParams {
    fn default() -> Self {
        Self {
            p: parse_decimal("p", P_DEC).expect("valid prime"),
            q: parse_decimal("q", Q_DEC).expect("valid q"),
            g: parse_decimal("g", G_DEC).expect("valid generator"),
        }
    }
}
