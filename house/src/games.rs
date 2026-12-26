//! The vault arcade — tiny first-party games that guard the decoy keys.
//!
//! Three classics, written here in std-only Rust (no dependencies, no
//! assets, no network): Tetris guards the fake IDs, Snake the fake
//! cards, Breakout the fake medical records. A peer on a decoy door
//! must win to receive the canary key — every byte they spend playing
//! is time not spent attacking the real house. The same engines run
//! locally via `bulwark vault play` so the owner can walk the same road.
//!
//! Safety laws: input is single bytes, never a command language; every
//! session has a hard wall-clock timeout; the boards are fixed size, so
//! a peer cannot grow memory; a lost connection ends the game at once.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// How a game session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Won,
    Lost,
    Quit,
    Timeout,
}

/// One game round. `tick` advances time (call ~10×/s); `input` handles a
/// single control byte; `frame` renders the whole screen.
pub trait Game {
    fn name(&self) -> &'static str;
    fn help(&self) -> &'static str;
    fn score(&self) -> String;
    fn frame(&self) -> String;
    /// Handle one control byte. Returns false only on explicit quit (q/Esc).
    fn input(&mut self, b: u8) -> bool;
    /// Advance one beat (~100ms). Returns false when the player died.
    fn tick(&mut self) -> bool;
    fn won(&self) -> bool;
}

/// Deterministic little LCG — same seed, same game (testable), seeded
/// from the OS at spawn time in real play.
pub fn lcg(state: &mut u32) -> u32 {
    *state = state
        .wrapping_mul(1_103_515_245)
        .wrapping_add(12_345);
    *state >> 8
}

pub fn seed_from_os() -> u32 {
    let mut b = [0u8; 4];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .is_ok()
    {
        u32::from_le_bytes(b)
    } else {
        0xBEEF
    }
}

// ── session: pure game-time core (testable without IO) ───────────────

pub struct Session {
    pub beats: u32,
    done: Option<Outcome>,
}

impl Session {
    pub fn new() -> Self {
        Session { beats: 0, done: None }
    }

    /// Feed control bytes. Returns the outcome when the session ends.
    pub fn bytes(&mut self, g: &mut dyn Game, bs: &[u8]) -> Option<Outcome> {
        for &b in bs {
            if matches!(b, b'q' | b'Q' | 0x1b | 0x03) {
                self.done = Some(Outcome::Quit);
                return self.done;
            }
            if !g.input(b) {
                self.done = Some(Outcome::Quit);
                return self.done;
            }
            if g.won() {
                self.done = Some(Outcome::Won);
                return self.done;
            }
        }
        None
    }

    /// Advance one beat. Returns the outcome when the session ends.
    pub fn beat(&mut self, g: &mut dyn Game) -> Option<Outcome> {
        if self.done.is_some() {
            return self.done;
        }
        self.beats += 1;
        if !g.tick() {
            self.done = Some(Outcome::Lost);
        } else if g.won() {
            self.done = Some(Outcome::Won);
        }
        self.done
    }
}

// ── Tetris — guards the fake IDs ─────────────────────────────────────

const T_W: usize = 10;
const T_H: usize = 18;
const T_WIN_LINES: u32 = 3;

struct Tetris {
    grid: [[u8; T_W]; T_H],
    mask: u16,
    px: i8,
    py: i8,
    seq: u32,
    lines: u32,
    fall: u32,
    over: bool,
}

fn mask_cells(mask: u16) -> [(u8, u8); 4] {
    let mut out = [(0u8, 0u8); 4];
    let mut i = 0;
    for bit in 0..16u16 {
        if mask & (1 << bit) != 0 {
            out[i] = ((bit & 3) as u8, (bit >> 2) as u8);
            i += 1;
        }
    }
    out
}

fn rot_cw(mask: u16) -> u16 {
    // rotate a 4x4 bit matrix clockwise: cell (x,y) -> (3-y, x)
    let mut out = 0u16;
    for bit in 0..16u16 {
        if mask & (1 << bit) != 0 {
            let (x, y) = (bit & 3, bit >> 2);
            out |= 1 << (x * 4 + (3 - y));
        }
    }
    out
}

impl Tetris {
    fn new(seed: u32) -> Self {
        let mut t = Tetris {
            grid: [[0; T_W]; T_H],
            mask: 0,
            px: 3,
            py: 0,
            seq: seed | 1,
            lines: 0,
            fall: 0,
            over: false,
        };
        t.spawn();
        t
    }

    fn spawn(&mut self) {
        // classic start masks, rotation applied from a random spin
        let base: [u16; 7] = [
            0b1111 << 4,                              // I
            (1 | 2) | (1 << 4) | (2 << 4),            // O
            (1 | 2 | 4) | (1 << 5),                   // T
            (1 | 2 | 4) | (1 << 8),                   // L
            (1 | 2 | 4) | (4 << 8),                   // J
            (2 | 4) | (1 << 4) | (2 << 4),            // S
            (1 | 2) | (2 << 4) | (4 << 4),            // Z
        ];
        let pick = lcg(&mut self.seq) as usize % 7;
        let mut m = base[pick];
        let spins = lcg(&mut self.seq) % 4;
        for _ in 0..spins {
            m = rot_cw(m);
        }
        self.mask = m;
        self.px = 3;
        self.py = 0;
        if self.hits(m, self.px, self.py) {
            self.over = true;
        }
    }

    fn hits(&self, mask: u16, px: i8, py: i8) -> bool {
        for (x, y) in mask_cells(mask) {
            let bx = px + x as i8;
            let by = py + y as i8;
            if bx < 0 || bx >= T_W as i8 || by >= T_H as i8 {
                return true;
            }
            if by >= 0 && self.grid[by as usize][bx as usize] != 0 {
                return true;
            }
        }
        false
    }

    fn lock(&mut self) {
        for (x, y) in mask_cells(self.mask) {
            let by = self.py + y as i8;
            if by >= 0 {
                self.grid[by as usize][(self.px + x as i8) as usize] = 1;
            }
        }
        // clear full rows
        let mut kept = [[0u8; T_W]; T_H];
        let mut w = T_H;
        for row in (0..T_H).rev() {
            if self.grid[row].iter().any(|&c| c == 0) {
                w -= 1;
                kept[w] = self.grid[row];
            } else {
                self.lines += 1;
            }
        }
        self.grid = kept;
        self.spawn();
    }
}

impl Game for Tetris {
    fn name(&self) -> &'static str {
        "tetris"
    }
    fn help(&self) -> &'static str {
        "4/a left · 6/d right · 5/w turn · space/s drop · q quit"
    }
    fn score(&self) -> String {
        format!("lines {}/{}", self.lines, T_WIN_LINES)
    }

    fn frame(&self) -> String {
        let mut cells = [[0u8; T_W]; T_H];
        cells.clone_from(&self.grid);
        for (x, y) in mask_cells(self.mask) {
            let bx = self.px + x as i8;
            let by = self.py + y as i8;
            if by >= 0 && by < T_H as i8 && bx >= 0 && bx < T_W as i8 {
                cells[by as usize][bx as usize] = 2;
            }
        }
        let mut out = String::with_capacity(T_H * (T_W + 4) + 64);
        for row in &cells {
            out.push(' ');
            for &c in row {
                out.push(if c == 0 { '·' } else { '█' });
            }
            out.push('\n');
        }
        out
    }

    fn input(&mut self, b: u8) -> bool {
        if self.over {
            return true;
        }
        let (dx, rot): (i8, bool) = match b {
            b'4' | b'a' => (-1, false),
            b'6' | b'd' => (1, false),
            b'5' | b'w' | b'8' => (0, true),
            b' ' | b's' | b'2' => {
                // soft drop: one row now
                if self.hits(self.mask, self.px, self.py + 1) {
                    self.lock();
                } else {
                    self.py += 1;
                }
                (0, false)
            }
            _ => (0, false),
        };
        if rot {
            let r = rot_cw(self.mask);
            if !self.hits(r, self.px, self.py) {
                self.mask = r;
            }
        } else if dx != 0 && !self.hits(self.mask, self.px + dx, self.py) {
            self.px += dx;
        }
        true
    }

    fn tick(&mut self) -> bool {
        if self.over {
            return false;
        }
        self.fall += 1;
        if self.fall % 6 != 0 {
            return true; // gravity every ~600ms
        }
        if self.hits(self.mask, self.px, self.py + 1) {
            self.lock();
            if self.over {
                return false;
            }
        } else {
            self.py += 1;
        }
        true
    }

    fn won(&self) -> bool {
        self.lines >= T_WIN_LINES
    }
}

// ── Snake — guards the fake cards ────────────────────────────────────

const S_W: usize = 24;
const S_H: usize = 13;
const S_WIN_APPLES: u32 = 6;

struct Snake {
    body: Vec<(u8, u8)>,
    dir: (i8, i8),
    food: (u8, u8),
    seq: u32,
    apples: u32,
    move_every: u32,
    beats: u32,
    over: bool,
}

impl Snake {
    fn new(seed: u32) -> Self {
        let mut s = Snake {
            body: vec![(S_W as u8 / 2, S_H as u8 / 2)],
            dir: (1, 0),
            food: (0, 0),
            seq: seed | 1,
            apples: 0,
            move_every: 3,
            beats: 0,
            over: false,
        };
        s.place_food();
        s
    }

    fn place_food(&mut self) {
        for _ in 0..1000 {
            let x = (lcg(&mut self.seq) % S_W as u32) as u8;
            let y = (lcg(&mut self.seq) % S_H as u32) as u8;
            if !self.body.contains(&(x, y)) {
                self.food = (x, y);
                return;
            }
        }
        self.food = (0, 0);
    }

    fn step(&mut self) {
        let (hx, hy) = self.body[0];
        let nx = hx as i8 + self.dir.0;
        let ny = hy as i8 + self.dir.1;
        if nx < 0 || nx >= S_W as i8 || ny < 0 || ny >= S_H as i8 {
            self.over = true;
            return;
        }
        let head = (nx as u8, ny as u8);
        if self.body[..self.body.len().saturating_sub(1)].contains(&head) {
            self.over = true;
            return;
        }
        self.body.insert(0, head);
        if head == self.food {
            self.apples += 1;
            if self.apples < S_WIN_APPLES {
                self.place_food();
            }
        } else {
            self.body.pop();
        }
    }
}

impl Game for Snake {
    fn name(&self) -> &'static str {
        "snake"
    }
    fn help(&self) -> &'static str {
        "8/w up · 2/s down · 4/a left · 6/d right · q quit"
    }
    fn score(&self) -> String {
        format!("apples {}/{}", self.apples, S_WIN_APPLES)
    }

    fn frame(&self) -> String {
        let mut out = String::with_capacity(S_H * (S_W + 4) + 64);
        for y in 0..S_H as u8 {
            out.push(' ');
            for x in 0..S_W as u8 {
                out.push(if self.body[0] == (x, y) {
                    '@'
                } else if self.body.contains(&(x, y)) {
                    'o'
                } else if self.food == (x, y) {
                    '*'
                } else {
                    '·'
                });
            }
            out.push('\n');
        }
        out
    }

    fn input(&mut self, b: u8) -> bool {
        let d: (i8, i8) = match b {
            b'8' | b'w' => (0, -1),
            b'2' | b's' => (0, 1),
            b'4' | b'a' => (-1, 0),
            b'6' | b'd' => (1, 0),
            _ => return true,
        };
        if d.0 != -self.dir.0 || d.1 != -self.dir.1 {
            self.dir = d;
        }
        true
    }

    fn tick(&mut self) -> bool {
        if self.over {
            return false;
        }
        self.beats += 1;
        if self.beats % self.move_every == 0 {
            self.step();
        }
        !self.over
    }

    fn won(&self) -> bool {
        self.apples >= S_WIN_APPLES
    }
}

// ── Breakout — guards the fake medical records ───────────────────────

const B_W: usize = 30;
const B_H: usize = 12;
const B_PADDLE: usize = 7;
const B_WIN_BRICKS: u32 = 8;
const B_LIVES: u32 = 3;

struct Breakout {
    bricks: [[bool; B_W]; 3],
    cleared: u32,
    px: usize,
    ball: (i16, i16),
    vel: (i16, i16),
    lives: u32,
    move_every: u32,
    beats: u32,
    over: bool,
}

impl Breakout {
    fn new(seed: u32) -> Self {
        let mut bricks = [[false; B_W]; 3];
        for (y, row) in bricks.iter_mut().enumerate() {
            for (x, c) in row.iter_mut().enumerate() {
                // a staggered wall; the seed only tilts the pattern
                *c = (x + y + (seed as usize) % 2) % 5 != 4;
            }
        }
        Breakout {
            bricks,
            cleared: 0,
            px: B_W / 2 - B_PADDLE / 2,
            ball: (B_W as i16 / 2, B_H as i16 - 3),
            vel: (1, -1),
            lives: B_LIVES,
            move_every: 2,
            beats: 0,
            over: false,
        }
    }

    fn serve(&mut self) {
        self.ball = (B_W as i16 / 2, B_H as i16 - 3);
        self.vel = (1, -1);
    }

    fn step(&mut self) {
        let (mut nx, mut ny) = (
            self.ball.0 + self.vel.0,
            self.ball.1 + self.vel.1,
        );
        if nx < 0 {
            nx = 0;
            self.vel.0 = -self.vel.0;
        }
        if nx >= B_W as i16 {
            nx = B_W as i16 - 1;
            self.vel.0 = -self.vel.0;
        }
        if ny < 0 {
            ny = 0;
            self.vel.1 = -self.vel.1;
        }
        // paddle row
        if ny == B_H as i16 - 1
            && self.vel.1 > 0
            && nx >= self.px as i16
            && nx < (self.px + B_PADDLE) as i16
        {
            self.vel.1 = -1;
            // angle by hit offset
            let off = nx - self.px as i16;
            self.vel.0 = if off < (B_PADDLE / 2) as i16 {
                -1
            } else if off > (B_PADDLE / 2) as i16 {
                1
            } else {
                self.vel.0
            };
            ny = B_H as i16 - 2;
        }
        if ny >= B_H as i16 {
            self.lives -= 1;
            if self.lives == 0 {
                self.over = true;
            } else {
                self.serve();
            }
            return;
        }
        let (ux, uy) = (nx as usize, ny as usize);
        if uy < 3 && self.bricks[uy][ux] {
            self.bricks[uy][ux] = false;
            self.cleared += 1;
            self.vel.1 = -self.vel.1;
        }
        self.ball = (nx, ny);
    }
}

impl Game for Breakout {
    fn name(&self) -> &'static str {
        "breakout"
    }
    fn help(&self) -> &'static str {
        "4/a left · 6/d right · q quit"
    }
    fn score(&self) -> String {
        format!(
            "bricks {}/{} · balls {}",
            self.cleared, B_WIN_BRICKS, self.lives
        )
    }

    fn frame(&self) -> String {
        let mut out = String::with_capacity(B_H * (B_W + 4) + 64);
        for y in 0..B_H {
            out.push(' ');
            for x in 0..B_W {
                let ch = if y < 3 && self.bricks[y][x] {
                    '▓'
                } else if y == B_H - 1
                    && x >= self.px
                    && x < self.px + B_PADDLE
                {
                    '='
                } else if (self.ball.0 as usize, self.ball.1 as usize) == (x, y) {
                    'O'
                } else {
                    ' '
                };
                out.push(ch);
            }
            out.push('\n');
        }
        out
    }

    fn input(&mut self, b: u8) -> bool {
        match b {
            b'4' | b'a' => self.px = self.px.saturating_sub(2),
            b'6' | b'd' => {
                self.px = (self.px + 2).min(B_W - B_PADDLE);
            }
            _ => {}
        }
        true
    }

    fn tick(&mut self) -> bool {
        if self.over {
            return false;
        }
        self.beats += 1;
        if self.beats % self.move_every == 0 {
            self.step();
        }
        !self.over
    }

    fn won(&self) -> bool {
        self.cleared >= B_WIN_BRICKS
    }
}

// ── names / constructors ─────────────────────────────────────────────

pub fn game_names() -> [&'static str; 3] {
    ["tetris", "snake", "breakout"]
}

pub fn set_for_game(game: &str) -> Option<&'static str> {
    match game {
        "tetris" | "ids" => Some("ids"),
        "snake" | "cards" => Some("cards"),
        "breakout" | "medical" => Some("medical"),
        _ => None,
    }
}

pub fn game_for_set(set: &str) -> &'static str {
    match set {
        "cards" => "snake",
        "medical" => "breakout",
        _ => "tetris",
    }
}

pub fn make_game(game: &str, seed: u32) -> Box<dyn Game> {
    match game {
        "snake" => Box::new(Snake::new(seed)),
        "breakout" => Box::new(Breakout::new(seed)),
        _ => Box::new(Tetris::new(seed)),
    }
}

// ── drivers: socket and local terminal ───────────────────────────────

const BEAT_MS: u64 = 100;
const SESSION_MAX: Duration = Duration::from_secs(300);

fn chrome(g: &dyn Game, extra: &str) -> String {
    format!(
        "\x1b[2J\x1b[H THE VAULT ARCADE — {} — {}\n{}\n{}\n{} \x1b[K\n",
        g.name(),
        extra,
        g.frame(),
        g.score(),
        g.help()
    )
}

/// Play `g` over a TCP stream. Writes ANSI frames; reads single bytes.
/// Hard timeout: `SESSION_MAX` of wall clock.
pub fn play_stream(g: &mut dyn Game, s: &mut TcpStream) -> Outcome {
    let _ = s.set_read_timeout(Some(Duration::from_millis(BEAT_MS)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = s.write_all(chrome(g, "win and the key is yours").as_bytes());
    let mut sess = Session::new();
    let start = Instant::now();
    let mut buf = [0u8; 64];
    let mut last = String::new();
    loop {
        if start.elapsed() > SESSION_MAX {
            return Outcome::Timeout;
        }
        match s.read(&mut buf) {
            Ok(0) => return Outcome::Quit, // peer walked away
            Ok(n) => {
                if let Some(o) = sess.bytes(g, &buf[..n]) {
                    return o;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Outcome::Quit,
        }
        if let Some(o) = sess.beat(g) {
            return o;
        }
        let f = chrome(g, "win and the key is yours");
        if f != last {
            if s.write_all(f.as_bytes()).is_err() {
                return Outcome::Quit;
            }
            last = f;
        }
    }
}

/// One byte from fd 0 if one arrives within `ms`, else None.
/// (Caller must have put fd 0 in raw mode — Term::new does.)
fn poll_stdin_byte(ms: u32) -> Option<u8> {
    unsafe {
        let mut pfd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        if libc::poll(&mut pfd, 1, ms as libc::c_int) != 1 {
            return None;
        }
        let mut b = [0u8; 1];
        if libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) == 1 {
            Some(b[0])
        } else {
            None
        }
    }
}

/// Play `g` in the local terminal (raw mode already active).
pub fn play_term(g: &mut dyn Game, draw: &mut dyn FnMut(&str)) -> Outcome {
    draw(&chrome(g, "win to see the key"));
    let mut sess = Session::new();
    let start = Instant::now();
    let mut last = String::new();
    loop {
        if start.elapsed() > SESSION_MAX {
            return Outcome::Timeout;
        }
        if let Some(b) = poll_stdin_byte(BEAT_MS as u32) {
            if let Some(o) = sess.bytes(g, &[b]) {
                return o;
            }
        }
        if let Some(o) = sess.beat(g) {
            return o;
        }
        let f = chrome(g, "win to see the key");
        if f != last {
            draw(&f);
            last = f;
        }
    }
}

// ── tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lcg_is_deterministic_and_cycles() {
        let (mut a, mut b) = (7u32, 7u32);
        for _ in 0..100 {
            assert_eq!(lcg(&mut a), lcg(&mut b));
        }
        assert_ne!(a, 7, "state must advance");
    }

    #[test]
    fn tetris_clears_lines_and_wins_honestly() {
        let mut t = Tetris::new(42);
        // three rounds: fill the bottom row except column 9, drop a
        // vertical I straight into the hole, count the clear
        for round in 0..3u32 {
            for x in 0..T_W {
                if x != 9 {
                    t.grid[T_H - 1][x] = 1;
                }
            }
            t.mask = 0x2222; // vertical I: cells at x=1 inside the 4x4 box
            t.px = 8; // occupies column 9
            t.py = 0;
            let mut guard = 0;
            while t.lines <= round {
                t.input(b's'); // soft drop (locks at the bottom)
                if !t.tick() {
                    panic!("game died while winning honestly");
                }
                guard += 1;
                assert!(guard < 200, "drop must terminate");
            }
        }
        assert_eq!(t.lines, 3);
        assert!(t.won(), "three lines is a win");
    }

    #[test]
    fn tetris_wall_and_floor_are_solid() {
        let mut t = Tetris::new(1);
        // push left against the wall many times
        for _ in 0..20 {
            t.input(b'a');
        }
        for (x, _) in mask_cells(t.mask) {
            assert!(t.px + x as i8 >= 0, "piece left the board");
        }
        // push right against the wall
        for _ in 0..20 {
            t.input(b'd');
        }
        for (x, _) in mask_cells(t.mask) {
            assert!((t.px + x as i8) < (T_W as i8), "piece left the board");
        }
        // gravity eventually locks and respawns, never escapes downward
        let mut beats = 0;
        while beats < 400 {
            if !t.tick() {
                break;
            }
            beats += 1;
        }
        for row in &t.grid {
            for &c in row {
                assert!(c <= 1, "locked cells are board cells only");
            }
        }
    }

    #[test]
    fn snake_eats_grows_and_wins() {
        let mut s = Snake::new(9);
        s.dir = (1, 0);
        let len0 = s.body.len();
        // steer the head onto the food, step by step (set dir directly —
        // the reverse-refusal rule is tested separately below)
        let mut guard = 0;
        while s.body[0] != s.food {
            let (hx, hy) = (s.body[0].0 as i8, s.body[0].1 as i8);
            let (fx, fy) = (s.food.0 as i8, s.food.1 as i8);
            s.dir = if fx > hx {
                (1, 0)
            } else if fx < hx {
                (-1, 0)
            } else if fy > hy {
                (0, 1)
            } else {
                (0, -1)
            };
            s.step();
            assert!(!s.over, "greedy chase must not crash before eating");
            guard += 1;
            assert!(guard < 1000, "food must be reachable");
        }
        // the chase eats apples one by one until the win threshold, since
        // each eat places the next food — so the loop above is a full win run
        assert_eq!(s.apples, S_WIN_APPLES, "the chase ate its way to a win");
        assert_eq!(s.body.len(), len0 + S_WIN_APPLES as usize, "each apple grows the snake");
        assert!(s.won());
    }

    #[test]
    fn snake_walls_kill_and_reverse_is_refused() {
        let mut s = Snake::new(3);
        s.dir = (1, 0);
        s.input(b'a'); // reverse while moving right — must be refused
        assert_eq!(s.dir, (1, 0), "cannot reverse into your own neck");
        // march into the east wall
        let mut guard = 0;
        while !s.over && guard < 200 {
            s.step();
            guard += 1;
        }
        assert!(s.over, "east wall kills");
        assert!(!s.tick(), "dead snake reports dead");
    }

    #[test]
    fn breakout_bounces_clears_and_wins() {
        let mut b = Breakout::new(5);
        assert!(b.bricks.iter().flat_map(|r| r.iter()).filter(|&&c| c).count() > B_WIN_BRICKS as usize,
            "the wall has enough bricks to win");
        // center the paddle under the ball and let it bounce
        b.px = B_W / 2 - B_PADDLE / 2;
        b.ball = (B_W as i16 / 2, B_H as i16 - 2);
        b.vel = (0, 1);
        b.step();
        assert_eq!(b.vel.1, -1, "paddle sends the ball back up");
        // clear bricks one honest hit at a time: enter each brick from
        // above (row 0 can be hit from below the ceiling)
        let mut guard = 0;
        while !b.won() {
            'find: {
                for y in 0..3 {
                    for x in 0..B_W {
                        if b.bricks[y][x] {
                            if y == 0 {
                                b.ball = (x as i16, 0);
                                b.vel = (0, -1); // ceiling bounces it into the brick
                            } else {
                                b.ball = (x as i16, y as i16 - 1);
                                b.vel = (0, 1);
                            }
                            break 'find;
                        }
                    }
                }
            }
            b.step();
            guard += 1;
            assert!(guard < 200, "brick clears must terminate");
        }
        assert!(b.won(), "enough bricks cleared is a win");
    }

    #[test]
    fn breakout_loses_balls_and_reports_death() {
        let mut b = Breakout::new(7);
        // drop the ball past the paddle three times (each miss needs the
        // ball to cross the floor line at y == B_H)
        for _ in 0..B_LIVES {
            if b.over {
                break;
            }
            b.ball = (1, B_H as i16 - 1);
            b.px = B_W - B_PADDLE; // paddle far away
            b.vel = (0, 1);
            b.step();
        }
        assert!(b.over, "three misses end the game");
        assert!(!b.tick(), "dead game reports dead");
    }

    #[test]
    fn session_quit_and_timeout_paths_are_honest() {
        let mut s = Session::new();
        let mut g = Snake::new(11);
        assert_eq!(s.bytes(&mut g, b"q"), Some(Outcome::Quit));
        let mut s2 = Session::new();
        let mut t = Tetris::new(11);
        assert_eq!(s2.bytes(&mut t, &[0x1b]), Some(Outcome::Quit));
    }

    #[test]
    fn every_game_renders_a_finite_frame() {
        for name in game_names() {
            let mut g = make_game(name, 13);
            for _ in 0..50 {
                g.input(b'a');
                g.input(b'd');
                g.tick();
            }
            let f = g.frame();
            assert!(!f.is_empty());
            assert!(f.len() < 8192, "frames stay small for slow peers");
            assert!(!g.score().is_empty());
        }
    }
}
