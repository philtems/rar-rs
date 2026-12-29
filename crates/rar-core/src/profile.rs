//! Optional encoder profiling (Cargo feature `profile`).
//!
//! When the `profile` feature is disabled all counters and timers compile to
//! nothing and [`ProfileStats`] stays zeroed. Enable it with:
//!
//! ```text
//! cargo run --release --offline -p rar-core --features profile \
//!     --example profile_encode -- file.bin
//! ```

/// Accumulated encoder profile counters and timings.
///
/// All durations are in nanoseconds. Counters are only updated when the
/// `profile` Cargo feature is enabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileStats {
    // Overall work.
    pub files: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub total_ns: u64,

    // Time split by phase.
    pub filter_ns: u64,
    pub parse_ns: u64,
    pub precompute_ns: u64,
    pub parse_loop_ns: u64,
    pub parse_emit_ns: u64,
    pub huffman_ns: u64,
    pub huffman_counts_ns: u64,
    pub huffman_tables_ns: u64,
    pub huffman_symbols_ns: u64,
    pub sink_flush_ns: u64,
    pub commit_ns: u64,

    // Stream content.
    pub filter_records: u64,
    pub blocks: u64,
    pub symbols: u64,
    pub literals: u64,
    pub match_rep: u64,
    pub match_new: u64,
    pub filter_symbols: u64,
    pub positions: u64,
    pub parser_symbols: u64,

    // Match search / DP counters.
    pub hash_inserts: u64,
    pub match_len_calls: u64,
    pub chain_steps: u64,
    pub rep_checks: u64,
    pub rep_hits: u64,
    pub short_candidates: u64,
    pub short_hits: u64,
    pub mid_candidates: u64,
    pub mid_hits: u64,
    pub deep_candidates: u64,
    pub deep_hits: u64,
    pub classic_candidates: u64,
    pub classic_hits: u64,
    pub cache_hits: u64,
    pub relax_calls: u64,
    pub relax_iterations: u64,
    pub relax_updates: u64,
    pub rep_relax_iterations: u64,
    pub rep_relax_updates: u64,
    pub literal_relax_updates: u64,
}

/// True when this build has the `profile` feature enabled.
pub const fn enabled() -> bool {
    cfg!(feature = "profile")
}

macro_rules! add_fields {
    ($($fn_name:ident => $field:ident),* $(,)?) => {
        $(
            #[inline(always)]
            pub(crate) fn $fn_name(&mut self, value: u64) {
                #[cfg(feature = "profile")]
                {
                    self.$field = self.$field.saturating_add(value);
                }
                #[cfg(not(feature = "profile"))]
                let _ = value;
            }
        )*
    };
}

impl ProfileStats {
    add_fields! {
        add_files => files,
        add_input_bytes => input_bytes,
        add_output_bytes => output_bytes,
        add_total_ns => total_ns,
        add_filter_ns => filter_ns,
        add_parse_ns => parse_ns,
        add_precompute_ns => precompute_ns,
        add_parse_loop_ns => parse_loop_ns,
        add_parse_emit_ns => parse_emit_ns,
        add_huffman_ns => huffman_ns,
        add_huffman_counts_ns => huffman_counts_ns,
        add_huffman_tables_ns => huffman_tables_ns,
        add_huffman_symbols_ns => huffman_symbols_ns,
        add_sink_flush_ns => sink_flush_ns,
        add_commit_ns => commit_ns,
        add_filter_records => filter_records,
        add_positions => positions,
        add_parser_symbols => parser_symbols,
        add_hash_insert => hash_inserts,
        add_match_len => match_len_calls,
        add_chain_step => chain_steps,
        add_rep_check => rep_checks,
        add_rep_hit => rep_hits,
        add_short_candidate => short_candidates,
        add_short_hit => short_hits,
        add_mid_candidate => mid_candidates,
        add_mid_hit => mid_hits,
        add_deep_candidate => deep_candidates,
        add_deep_hit => deep_hits,
        add_classic_candidate => classic_candidates,
        add_classic_hit => classic_hits,
        add_cache_hit => cache_hits,
        add_relax_call => relax_calls,
        add_relax_iteration => relax_iterations,
        add_relax_update => relax_updates,
        add_rep_relax_iteration => rep_relax_iterations,
        add_rep_relax_update => rep_relax_updates,
        add_literal_relax_update => literal_relax_updates,
    }

    #[inline(always)]
    pub(crate) fn inc_rep_check(&mut self) {
        self.add_rep_check(1);
    }
    #[inline(always)]
    pub(crate) fn inc_rep_hit(&mut self) {
        self.add_rep_hit(1);
    }
    #[inline(always)]
    pub(crate) fn inc_short_candidate(&mut self) {
        self.add_short_candidate(1);
    }
    #[inline(always)]
    pub(crate) fn inc_short_hit(&mut self) {
        self.add_short_hit(1);
    }
    #[inline(always)]
    pub(crate) fn inc_mid_candidate(&mut self) {
        self.add_mid_candidate(1);
    }
    #[inline(always)]
    pub(crate) fn inc_mid_hit(&mut self) {
        self.add_mid_hit(1);
    }
    #[inline(always)]
    pub(crate) fn inc_deep_candidate(&mut self) {
        self.add_deep_candidate(1);
    }
    #[inline(always)]
    pub(crate) fn inc_deep_hit(&mut self) {
        self.add_deep_hit(1);
    }
    #[inline(always)]
    pub(crate) fn inc_classic_candidate(&mut self) {
        self.add_classic_candidate(1);
    }
    #[inline(always)]
    pub(crate) fn inc_classic_hit(&mut self) {
        self.add_classic_hit(1);
    }
    #[inline(always)]
    pub(crate) fn inc_cache_hit(&mut self) {
        self.add_cache_hit(1);
    }
    #[inline(always)]
    pub(crate) fn inc_match_len(&mut self) {
        self.add_match_len(1);
    }
    #[inline(always)]
    pub(crate) fn inc_chain_step(&mut self) {
        self.add_chain_step(1);
    }
    #[inline(always)]
    pub(crate) fn inc_relax_call(&mut self) {
        self.add_relax_call(1);
    }
    #[inline(always)]
    pub(crate) fn inc_relax_iteration(&mut self) {
        self.add_relax_iteration(1);
    }
    #[inline(always)]
    pub(crate) fn inc_relax_update(&mut self) {
        self.add_relax_update(1);
    }
    #[inline(always)]
    pub(crate) fn inc_rep_relax_iteration(&mut self) {
        self.add_rep_relax_iteration(1);
    }
    #[inline(always)]
    pub(crate) fn inc_rep_relax_update(&mut self) {
        self.add_rep_relax_update(1);
    }
    #[inline(always)]
    pub(crate) fn inc_literal_relax_update(&mut self) {
        self.add_literal_relax_update(1);
    }
    #[inline(always)]
    pub(crate) fn inc_hash_insert(&mut self) {
        self.add_hash_insert(1);
    }
    #[inline(always)]
    pub(crate) fn inc_parser_symbol(&mut self) {
        self.add_parser_symbols(1);
    }

    /// Record one encoded Huffman block and its NC symbol frequencies.
    #[inline(always)]
    pub(crate) fn record_block(&mut self, block_symbols: u64, nc_freqs: &[u64]) {
        #[cfg(feature = "profile")]
        {
            self.blocks = self.blocks.saturating_add(1);
            self.symbols = self.symbols.saturating_add(block_symbols);
            let mut literals = 0u64;
            let mut match_rep = 0u64;
            let mut match_new = 0u64;
            for (sym, &freq) in nc_freqs.iter().enumerate() {
                match sym {
                    0..=255 => literals = literals.saturating_add(freq),
                    256 => self.filter_symbols = self.filter_symbols.saturating_add(freq),
                    257..=261 => match_rep = match_rep.saturating_add(freq),
                    262..=305 => match_new = match_new.saturating_add(freq),
                    _ => {}
                }
            }
            self.literals = self.literals.saturating_add(literals);
            self.match_rep = self.match_rep.saturating_add(match_rep);
            self.match_new = self.match_new.saturating_add(match_new);
        }
        #[cfg(not(feature = "profile"))]
        {
            let _ = (block_symbols, nc_freqs);
        }
    }

    /// Add another profile snapshot into this one.
    pub fn merge(&mut self, other: &ProfileStats) {
        #[cfg(feature = "profile")]
        {
            self.files += other.files;
            self.input_bytes += other.input_bytes;
            self.output_bytes += other.output_bytes;
            self.total_ns += other.total_ns;
            self.filter_ns += other.filter_ns;
            self.parse_ns += other.parse_ns;
            self.precompute_ns += other.precompute_ns;
            self.parse_loop_ns += other.parse_loop_ns;
            self.parse_emit_ns += other.parse_emit_ns;
            self.huffman_ns += other.huffman_ns;
            self.huffman_counts_ns += other.huffman_counts_ns;
            self.huffman_tables_ns += other.huffman_tables_ns;
            self.huffman_symbols_ns += other.huffman_symbols_ns;
            self.sink_flush_ns += other.sink_flush_ns;
            self.commit_ns += other.commit_ns;
            self.filter_records += other.filter_records;
            self.blocks += other.blocks;
            self.symbols += other.symbols;
            self.literals += other.literals;
            self.match_rep += other.match_rep;
            self.match_new += other.match_new;
            self.filter_symbols += other.filter_symbols;
            self.positions += other.positions;
            self.parser_symbols += other.parser_symbols;
            self.hash_inserts += other.hash_inserts;
            self.match_len_calls += other.match_len_calls;
            self.chain_steps += other.chain_steps;
            self.rep_checks += other.rep_checks;
            self.rep_hits += other.rep_hits;
            self.short_candidates += other.short_candidates;
            self.short_hits += other.short_hits;
            self.mid_candidates += other.mid_candidates;
            self.mid_hits += other.mid_hits;
            self.deep_candidates += other.deep_candidates;
            self.deep_hits += other.deep_hits;
            self.classic_candidates += other.classic_candidates;
            self.classic_hits += other.classic_hits;
            self.cache_hits += other.cache_hits;
            self.relax_calls += other.relax_calls;
            self.relax_iterations += other.relax_iterations;
            self.relax_updates += other.relax_updates;
            self.rep_relax_iterations += other.rep_relax_iterations;
            self.rep_relax_updates += other.rep_relax_updates;
            self.literal_relax_updates += other.literal_relax_updates;
        }
        #[cfg(not(feature = "profile"))]
        {
            let _ = other;
        }
    }
}

// Lightweight clock abstraction: zero-sized no-op when profiling is disabled.

#[cfg(feature = "profile")]
pub(crate) type ProfileInstant = std::time::Instant;
#[cfg(not(feature = "profile"))]
#[derive(Clone, Copy)]
pub(crate) struct ProfileInstant;

#[inline(always)]
pub(crate) fn prof_now() -> ProfileInstant {
    #[cfg(feature = "profile")]
    {
        std::time::Instant::now()
    }
    #[cfg(not(feature = "profile"))]
    {
        ProfileInstant
    }
}

#[inline(always)]
pub(crate) fn prof_elapsed_ns(start: ProfileInstant) -> u64 {
    #[cfg(feature = "profile")]
    {
        start.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
    #[cfg(not(feature = "profile"))]
    {
        let _ = start;
        0
    }
}
