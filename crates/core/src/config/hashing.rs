//! The `hashing` configuration section.

use std::fmt;
use std::str::FromStr;

use super::{Env, Section, UnknownValue};

/// The password hashing algorithm and its cost parameters.
///
/// [`Hashing::from_env`] reads the section from the environment:
///
/// ```
/// use laravel::config::Env;
/// use laravel::config::hashing::{HashDriver, Hashing};
///
/// let hashing = Hashing::from_env(&Env::from_iter([
///     ("HASH_DRIVER", "argon2id"),
///     ("BCRYPT_ROUNDS", "13"),
///     ("ARGON2_MEMORY", "65536"),
/// ]));
///
/// assert_eq!(hashing.driver, HashDriver::Argon2id);
/// assert_eq!(hashing.rounds, 13);
/// assert_eq!(hashing.argon2.memory, 65_536);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Section)]
pub struct Hashing {
    /// Which algorithm [`laravel::hash::make`](crate::hash::make) uses for new hashes, read from
    /// `HASH_DRIVER`. [`laravel::hash::check`](crate::hash::check) verifies both bcrypt and
    /// Argon2id hashes regardless of this setting.
    #[env("HASH_DRIVER", default = HashDriver::Bcrypt)]
    pub driver: HashDriver,
    /// The bcrypt cost, read from `BCRYPT_ROUNDS`. Each extra round doubles the time a hash
    /// takes. The rounds must be between 4 and 31. A value outside that range stops the
    /// application from starting, whether it comes from `BCRYPT_ROUNDS` or from code.
    #[env(with = rounds_from_env, default = 12)]
    pub rounds: u32,
    /// The Argon2id cost parameters, read from `ARGON2_MEMORY`, `ARGON2_TIME`, and
    /// `ARGON2_THREADS`. Invalid values stop the application from starting, whether they come
    /// from the environment or from code.
    #[env(with = argon2_from_env, default = Argon2::default())]
    pub argon2: Argon2,
}

/// The algorithm used to hash new passwords.
///
/// Driver names are case-insensitive (`bcrypt` or `argon2id`).
///
/// ```
/// use laravel::config::hashing::HashDriver;
///
/// assert_eq!("argon2id".parse::<HashDriver>()?, HashDriver::Argon2id);
/// # Ok::<(), laravel::config::UnknownValue>(())
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HashDriver {
    /// Bcrypt (`$2y$`), the default.
    #[default]
    Bcrypt,
    /// Argon2id (`$argon2id$`), a memory-hard algorithm recommended by OWASP.
    Argon2id,
}

impl HashDriver {
    /// Returns the driver's name, as `HASH_DRIVER` spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bcrypt => "bcrypt",
            Self::Argon2id => "argon2id",
        }
    }
}

impl fmt::Display for HashDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HashDriver {
    type Err = UnknownValue;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "bcrypt" => Ok(Self::Bcrypt),
            "argon2id" => Ok(Self::Argon2id),
            _ => Err(UnknownValue::new(value, "bcrypt, argon2id")),
        }
    }
}

/// The Argon2id cost parameters.
///
/// The defaults follow OWASP's recommendation for Argon2id (`19_456` KiB of memory, `2`
/// iterations, and `1` lane).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2 {
    /// Memory size in KiB (`m`), read from `ARGON2_MEMORY`. Must be at least `8 * threads`.
    pub memory: u32,
    /// Number of iterations (`t`), read from `ARGON2_TIME`. Must be at least `1`.
    pub time: u32,
    /// Degree of parallelism (`p`), read from `ARGON2_THREADS`. Must be between `1` and
    /// `16_777_215`.
    pub threads: u32,
}

impl Default for Argon2 {
    fn default() -> Self {
        Self {
            memory: 19_456,
            time: 2,
            threads: 1,
        }
    }
}

impl Argon2 {
    /// Reads the Argon2id parameters from `ARGON2_MEMORY`, `ARGON2_TIME`, and `ARGON2_THREADS`,
    /// falling back to [`Default`] for any variable that isn't set.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let defaults = Self::default();

        Self {
            memory: env.get::<Memory>("ARGON2_MEMORY").map_or(defaults.memory, |v| v.0),
            time: env.get::<Time>("ARGON2_TIME").map_or(defaults.time, |v| v.0),
            threads: env.get::<Threads>("ARGON2_THREADS").map_or(defaults.threads, |v| v.0),
        }
    }
}

fn rounds_from_env(env: &Env) -> Option<u32> {
    env.get::<Rounds>("BCRYPT_ROUNDS").map(|rounds| rounds.0)
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "`#[env(with = ..)]` takes a function that returns an `Option`"
)]
fn argon2_from_env(env: &Env) -> Option<Argon2> {
    Some(Argon2::from_env(env))
}

struct Rounds(u32);

impl FromStr for Rounds {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let rounds: u32 = value.parse().map_err(|error| format!("{error}"))?;

        crate::hash::valid_rounds(rounds).map(Self)
    }
}

struct Memory(u32);

impl FromStr for Memory {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let memory: u32 = value.parse().map_err(|error| format!("{error}"))?;

        crate::hash::valid_argon2_memory(memory).map(Self)
    }
}

struct Time(u32);

impl FromStr for Time {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let time: u32 = value.parse().map_err(|error| format!("{error}"))?;

        crate::hash::valid_argon2_time(time).map(Self)
    }
}

struct Threads(u32);

impl FromStr for Threads {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let threads: u32 = value.parse().map_err(|error| format!("{error}"))?;

        crate::hash::valid_argon2_threads(threads).map(Self)
    }
}
