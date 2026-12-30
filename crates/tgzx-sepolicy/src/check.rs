use std::collections::{HashMap, HashSet};

use crate::order::join;
use crate::parse::{parse, List, Node};
use crate::set::Set;
use crate::{Problem, Report, Sdk, Source};

/// Where a statement is: file, line, and the innermost `optional` around it.
#[derive(Clone, Copy, PartialEq)]
struct At {
    file: usize,
    line: u32,
    opt: Option<usize>,
}

struct Stmt<'a> {
    at: At,
    key: &'a str,
    args: &'a [Node<'a>],
}

struct Fail {
    at: At,
    text: String,
}

type R<T> = Result<T, String>;

/// Kinds of the names in one table: types, roles or categories.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Item,
    Attr,
    Alias,
}

struct Entry {
    kind: Kind,
    /// Number among the entries of the same kind.
    id: usize,
    at: At,
}

/// Names of one sort with their sets.
#[derive(Default)]
struct Table<'a> {
    what: &'static str,
    names: HashMap<&'a str, Entry>,
    items: Vec<&'a str>,
    attrs: usize,
    alias: Vec<Option<&'a str>>,
    /// Per attribute, the expressions that give its members.
    exprs: Vec<Vec<(At, &'a [Node<'a>])>>,
    sets: Vec<Option<Set>>,
}

impl<'a> Table<'a> {
    fn new(what: &'static str) -> Self {
        Table { what, ..Default::default() }
    }

    fn declare(&mut self, name: &'a str, kind: Kind, at: At, repeat: bool, files: &[Source]) -> R<()> {
        valid_name(name)?;
        if let Some(old) = self.names.get(name) {
            if old.kind == kind && repeat {
                return Ok(());
            }
            return Err(format!("{name} is already declared in {}:{}", files[old.at.file].name, old.at.line));
        }
        let id = match kind {
            Kind::Item => {
                self.items.push(name);
                self.items.len() - 1
            }
            Kind::Attr => {
                self.exprs.push(Vec::new());
                self.attrs += 1;
                self.attrs - 1
            }
            Kind::Alias => {
                self.alias.push(None);
                self.alias.len() - 1
            }
        };
        self.names.insert(name, Entry { kind, id, at });
        Ok(())
    }

    /// The entry behind a name, through its aliases.
    fn get(&self, name: &str) -> R<(Kind, usize)> {
        let mut name = name;
        for _ in 0..=self.alias.len() {
            let Some(e) = self.names.get(name) else { return Err(format!("unknown {} {name}", self.what)) };
            if e.kind != Kind::Alias {
                return Ok((e.kind, e.id));
            }
            match self.alias[e.id] {
                Some(to) => name = to,
                None => return Err(format!("alias {name} stands for nothing")),
            }
        }
        Err(format!("alias {name} stands for itself"))
    }

    fn item(&self, name: &str) -> R<usize> {
        match self.get(name)? {
            (Kind::Item, id) => Ok(id),
            _ => Err(format!("{name} is an attribute, a single {} is needed", self.what)),
        }
    }

    fn attr(&self, name: &str) -> R<usize> {
        match self.get(name)? {
            (Kind::Attr, id) => Ok(id),
            _ => Err(format!("{name} is not an attribute")),
        }
    }

    /// Checks the names and operators of an expression.
    fn resolve(&self, e: &[Node<'a>]) -> R<()> {
        self.walk(e, &mut |_| {})
    }

    fn walk(&self, e: &[Node<'a>], attr: &mut dyn FnMut(usize)) -> R<()> {
        let args = match operator(e)? {
            Some((_, a)) => a,
            None => e,
        };
        for n in args {
            match n {
                Node::Sym(s) => {
                    if let (Kind::Attr, id) = self.get(s)? {
                        attr(id);
                    }
                }
                Node::List(l) => self.walk(&l.items, attr)?,
            }
        }
        Ok(())
    }

    /// Members of an expression; the attributes in it must have their sets.
    fn eval(&self, e: &[Node<'a>]) -> Set {
        let n = self.items.len();
        let one = |x: &Node<'a>| match x {
            Node::Sym(s) => self.set_of(s),
            Node::List(l) => self.eval(&l.items),
        };
        match operator(e) {
            Ok(Some(("all", _))) => Set::full(n),
            Ok(Some(("not", a))) => {
                let mut s = one(&a[0]);
                s.invert();
                s
            }
            Ok(Some((op, a))) => {
                let (mut s, t) = (one(&a[0]), one(&a[1]));
                match op {
                    "and" => s.and(&t),
                    "or" => s.or(&t),
                    _ => s.xor(&t),
                }
                s
            }
            _ => {
                let mut s = Set::new(n);
                e.iter().for_each(|x| s.or(&one(x)));
                s
            }
        }
    }

    fn set_of(&self, name: &str) -> Set {
        match self.get(name) {
            Ok((Kind::Attr, id)) => self.sets[id].clone().unwrap_or_else(|| Set::new(self.items.len())),
            Ok((_, id)) => {
                let mut s = Set::new(self.items.len());
                s.insert(id);
                s
            }
            Err(_) => Set::new(self.items.len()),
        }
    }

    /// Computes the members of every attribute, in the order they depend on each other.
    fn evaluate(&mut self, fails: &mut Vec<Fail>) {
        self.sets = vec![None; self.attrs];
        let mut deps: Vec<Vec<usize>> = Vec::with_capacity(self.attrs);
        for id in 0..self.attrs {
            let mut d = Vec::new();
            for (_, e) in &self.exprs[id] {
                let _ = self.walk(e, &mut |a| d.push(a));
            }
            deps.push(d);
        }
        // 0: not seen, 1: being computed, 2: done
        let mut state = vec![0u8; self.attrs];
        for start in 0..self.attrs {
            let mut stack = vec![(start, 0)];
            while let Some((id, next)) = stack.pop() {
                if state[id] == 2 {
                    continue;
                }
                state[id] = 1;
                if let Some(d) = deps[id].get(next) {
                    stack.push((id, next + 1));
                    match state[*d] {
                        0 => stack.push((*d, 0)),
                        1 => {
                            fails.push(Fail { at: self.exprs[id][0].0, text: format!("{} attribute contains itself", self.what) });
                            state[*d] = 2;
                        }
                        _ => {}
                    }
                    continue;
                }
                let mut s = Set::new(self.items.len());
                for (_, e) in &self.exprs[id] {
                    s.or(&self.eval(e));
                }
                self.sets[id] = Some(s);
                state[id] = 2;
            }
        }
    }
}

/// Operator and arguments of an expression, or None for a plain list.
fn operator<'s, 'a>(e: &'s [Node<'a>]) -> R<Option<(&'a str, &'s [Node<'a>])>> {
    let Some(first) = e.first() else { return Err("empty expression".into()) };
    let want = match first.sym() {
        Some("and" | "or" | "xor") => 2,
        Some("not") => 1,
        Some("all") => 0,
        _ => return Ok(None),
    };
    let op = first.sym().unwrap();
    if e.len() - 1 != want {
        return Err(format!("{op} takes {want} arguments, not {}", e.len() - 1));
    }
    Ok(Some((op, &e[1..])))
}

fn valid_name(n: &str) -> R<()> {
    let good = n.len() < 2048
        && n.starts_with(|c: char| c.is_ascii_alphabetic())
        && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
    if !good {
        return Err(format!("{n} is not a valid name"));
    }
    Ok(())
}

/// Names that a statement may not declare, since Android 13.
fn not_reserved(what: &str, n: &str, sdk: Sdk) -> R<()> {
    let kind = match what {
        "type" | "typeattribute" | "typealias" if n == "self" => return Err("self is a reserved word".into()),
        "type" | "typeattribute" | "typealias" => n == "all" || (sdk >= Sdk(36, 0) && matches!(n, "notself" | "other")),
        "role" | "roleattribute" | "user" | "class" | "common" => n == "all",
        "category" => matches!(n, "all" | "range"),
        _ => return Ok(()),
    };
    if sdk >= Sdk(33, 0) && (kind || matches!(n, "and" | "or" | "xor" | "not")) {
        return Err(format!("{n} is a reserved word"));
    }
    Ok(())
}

fn sym<'a>(args: &'a [Node<'a>], i: usize) -> R<&'a str> {
    args.get(i).and_then(Node::sym).ok_or_else(|| format!("argument {} must be a name", i + 1))
}

fn list<'a>(args: &'a [Node<'a>], i: usize) -> R<&'a [Node<'a>]> {
    args.get(i).and_then(Node::list).map(|l| l.items.as_slice()).ok_or_else(|| format!("argument {} must be a list", i + 1))
}

fn text<'a>(n: Option<&Node<'a>>) -> R<&'a str> {
    match n {
        Some(Node::Sym(s)) => Ok(s),
        _ => Err("a name or a quoted string is needed".into()),
    }
}

fn count(args: &[Node], n: std::ops::RangeInclusive<usize>) -> R<()> {
    if n.contains(&args.len()) {
        return Ok(());
    }
    let want = if n.start() == n.end() { n.start().to_string() } else { format!("{} to {}", n.start(), n.end()) };
    Err(format!("{want} arguments are needed, not {}", args.len()))
}

#[derive(Default)]
struct Class<'a> {
    perms: HashSet<&'a str>,
    common: Option<&'a str>,
}

/// Names that are only declared and looked up.
type Names<'a> = HashMap<&'a str, At>;

fn declare<'a>(t: &mut Names<'a>, name: &'a str, at: At, files: &[Source]) -> R<()> {
    valid_name(name)?;
    if let Some(old) = t.get(name) {
        return Err(format!("{name} is already declared in {}:{}", files[old.file].name, old.line));
    }
    t.insert(name, at);
    Ok(())
}

struct Policy<'a> {
    files: &'a [Source<'a>],
    sdk: Sdk,
    types: Table<'a>,
    roles: Table<'a>,
    cats: Table<'a>,
    classes: HashMap<&'a str, Class<'a>>,
    commons: HashMap<&'a str, HashSet<&'a str>>,
    class_names: Names<'a>,
    common_names: Names<'a>,
    users: Names<'a>,
    sids: Names<'a>,
    sens: Names<'a>,
    /// Places in the order of `sensitivityorder` and `categoryorder`.
    sens_order: HashMap<&'a str, usize>,
    cat_order: HashMap<&'a str, usize>,
    /// Categories each sensitivity may have.
    sens_cats: HashMap<&'a str, Set>,
    user_roles: HashMap<&'a str, Set>,
    user_level: HashSet<&'a str>,
    user_range: HashMap<&'a str, (Level, Level)>,
    role_types: Vec<Set>,
}

#[derive(Clone, PartialEq)]
struct Level {
    sens: usize,
    cats: Set,
}

impl Level {
    fn dominates(&self, o: &Level) -> bool {
        self.sens >= o.sens && o.cats.within(&self.cats)
    }
}

/// Statements that are part of CIL but not judged here.
const UNSUPPORTED: &[&str] = &[
    "block", "blockabstract", "blockinherit", "in", "macro", "call", "boolean", "booleanif", "tunable", "tunableif",
    "classmap", "classmapping", "classpermission", "classpermissionset", "permissionx", "sensitivityalias",
    "sensitivityaliasactual", "categoryalias", "categoryaliasactual", "categoryset", "level", "levelrange", "context",
    "ipaddr", "nodecon", "portcon", "netifcon", "ibpkeycon", "ibendportcon", "filecon", "userattribute",
    "userattributeset", "userbounds", "userprefix", "selinuxuser", "selinuxuserdefault", "roletransition", "roleallow",
    "rolebounds", "rangetransition", "validatetrans", "mlsvalidatetrans", "constrain", "defaultuser", "defaultrole",
    "defaulttype", "defaultrange", "devicetreecon", "iomemcon", "ioportcon", "pcidevicecon", "pirqcon",
    "deny", "classcommonset",
];

/// The first release whose secilc knows a statement.
fn known_since(key: &str) -> Sdk {
    match key {
        "expandtypeattribute" => Sdk(27, 0),
        "deny" => Sdk(36, 0),
        "typeneveraudit" => Sdk(37, 1),
        _ => Sdk(0, 0),
    }
}

/// Policy capabilities and the first release whose secilc knows them.
const CAPABILITIES: &[(&str, Sdk)] = &[
    ("network_peer_controls", Sdk(0, 0)),
    ("open_perms", Sdk(0, 0)),
    ("extended_socket_class", Sdk(0, 0)),
    ("always_check_network", Sdk(0, 0)),
    ("cgroup_seclabel", Sdk(27, 0)),
    ("nnp_nosuid_transition", Sdk(28, 0)),
    ("genfs_seclabel_symlinks", Sdk(30, 0)),
    ("ioctl_skip_cloexec", Sdk(33, 0)),
    ("userspace_initial_context", Sdk(36, 0)),
    ("netlink_xperm", Sdk(36, 0)),
    ("netif_wildcard", Sdk(36, 1)),
    ("genfs_seclabel_wildcard", Sdk(36, 1)),
    ("functionfs_seclabel", Sdk(36, 1)),
    ("memfd_class", Sdk(37, 0)),
    ("bpf_token_perms", Sdk(37, 1)),
];

const ACCESS: &[&str] = &["allow", "auditallow", "dontaudit", "neverallow"];
const ACCESS_X: &[&str] = &["allowx", "auditallowx", "dontauditx", "neverallowx"];

struct Optionals<'a> {
    /// Names seen so far, where they must differ.
    names: Option<HashSet<&'a str>>,
    /// The optional around each one.
    parent: Vec<Option<usize>>,
    off: Vec<bool>,
}

impl Optionals<'_> {
    fn active(&self, mut o: Option<usize>) -> bool {
        while let Some(i) = o {
            if self.off[i] {
                return false;
            }
            o = self.parent[i];
        }
        true
    }
}

pub fn run(files: &[Source], sdk: Sdk) -> Report {
    let mut rep = Report::default();
    let mut trees: Vec<Vec<List>> = Vec::new();
    for f in files {
        trees.push(parse(f.text).unwrap_or_else(|(line, text)| {
            rep.errors.push(Problem { file: f.name.clone(), line, text });
            Vec::new()
        }));
    }
    if !rep.errors.is_empty() {
        return rep;
    }
    let mut opts = Optionals { parent: Vec::new(), off: Vec::new(), names: (sdk < Sdk(33, 0)).then(HashSet::new) };
    let mut stmts = Vec::new();
    let mut fails = Vec::new();
    for (file, tree) in trees.iter().enumerate() {
        flatten(tree, file, None, &mut opts, &mut stmts, &mut fails);
    }
    let problem = |at: At, text: String| Problem { file: files[at.file].name.clone(), line: at.line, text };
    // An optional with a statement that fails is left out; that can break others that used its names.
    loop {
        let mut round = Vec::new();
        let (p, info) = Policy::new(files, &stmts, &opts, sdk, &mut round);
        if round.is_empty() {
            p.conflicts(&stmts, &opts, &mut round);
        }
        let mut changed = false;
        for o in round.iter().filter_map(|f| f.at.opt) {
            changed |= !std::mem::replace(&mut opts.off[o], true);
        }
        if !changed {
            fails.extend(round);
            (rep.types, rep.attributes, rep.rules) = info;
            break;
        }
    }
    fails.sort_by_key(|f| (f.at.file, f.at.line));
    rep.errors = fails.into_iter().map(|f| problem(f.at, f.text)).collect();
    rep.unsupported = stmts
        .iter()
        .filter(|s| UNSUPPORTED.contains(&s.key) && known_since(s.key) <= sdk)
        .map(|s| problem(s.at, format!("{} is not supported by this check", s.key)))
        .collect();
    rep
}

fn flatten<'a>(tree: &'a [List<'a>], file: usize, opt: Option<usize>, o: &mut Optionals<'a>, out: &mut Vec<Stmt<'a>>, fails: &mut Vec<Fail>) {
    for l in tree {
        flatten_one(l, file, opt, o, out, fails);
    }
}

fn flatten_one<'a>(l: &'a List<'a>, file: usize, opt: Option<usize>, o: &mut Optionals<'a>, out: &mut Vec<Stmt<'a>>, fails: &mut Vec<Fail>) {
    let at = At { file, line: l.line, opt };
    let Some(key) = l.items.first().and_then(Node::sym) else {
        // an empty list is nothing; any other list must start with the name of a statement
        if !l.items.is_empty() {
            fails.push(Fail { at: At { opt: None, ..at }, text: "a statement must start with its name".into() });
        }
        return;
    };
    if key != "optional" {
        out.push(Stmt { at, key, args: &l.items[1..] });
        return;
    }
    if l.items.get(1).and_then(Node::sym).is_none() {
        fails.push(Fail { at: At { opt: None, ..at }, text: "an optional needs a name".into() });
        return;
    }
    if let (Some(names), Some(Node::Sym(n))) = (&mut o.names, l.items.get(1)) {
        if !names.insert(n) {
            fails.push(Fail { at: At { opt: None, ..at }, text: format!("optional {n} is there twice, Android 12 and older do not allow it") });
            return;
        }
    }
    o.parent.push(opt);
    o.off.push(false);
    let me = o.parent.len() - 1;
    for n in &l.items[2..] {
        match n {
            Node::List(l) => flatten_one(l, file, Some(me), o, out, fails),
            _ => fails.push(Fail { at: At { opt: None, ..at }, text: format!("unexpected {n} in an optional") }),
        }
    }
}

impl<'a> Policy<'a> {
    /// Reads the declarations, then checks every statement against them.
    fn new(files: &'a [Source<'a>], stmts: &'a [Stmt<'a>], opts: &Optionals, sdk: Sdk, fails: &mut Vec<Fail>) -> (Self, (usize, usize, usize)) {
        let mut p = Policy {
            files,
            sdk,
            types: Table::new("type"),
            roles: Table::new("role"),
            cats: Table::new("category"),
            classes: HashMap::new(),
            commons: HashMap::new(),
            class_names: Names::new(),
            common_names: Names::new(),
            users: Names::new(),
            sids: Names::new(),
            sens: Names::new(),
            sens_order: HashMap::new(),
            cat_order: HashMap::new(),
            sens_cats: HashMap::new(),
            user_roles: HashMap::new(),
            user_level: HashSet::new(),
            user_range: HashMap::new(),
            role_types: Vec::new(),
        };
        let live = || stmts.iter().filter(|s| opts.active(s.at.opt));
        let mut pass = |p: &mut Self, f: fn(&mut Self, &'a Stmt<'a>) -> R<()>| {
            for s in live() {
                if let Err(text) = f(p, s) {
                    fails.push(Fail { at: s.at, text: format!("{}: {text}", s.key) });
                }
            }
        };
        pass(&mut p, Self::declarations);
        pass(&mut p, Self::links);
        pass(&mut p, Self::members);
        let mut f2 = Vec::new();
        p.orders(&live().collect::<Vec<_>>(), &mut f2);
        p.types.evaluate(&mut f2);
        p.roles.evaluate(&mut f2);
        p.cats.evaluate(&mut f2);
        p.role_types = vec![Set::new(p.types.items.len()); p.roles.items.len()];
        pass(&mut p, Self::relations);
        pass(&mut p, Self::user_levels);
        pass(&mut p, Self::rules);
        p.whole(stmts, opts, &mut f2);
        fails.append(&mut f2);
        let rules = live().filter(|s| s.key.starts_with("allow")).count();
        let info = (p.types.items.len(), p.types.attrs, rules);
        (p, info)
    }

    fn declarations(&mut self, s: &'a Stmt<'a>) -> R<()> {
        let (a, at, files) = (s.args, s.at, self.files);
        let (again, sdk) = (self.sdk >= Sdk(28, 0), self.sdk);
        match s.key {
            "type" | "typeattribute" | "typealias" | "role" | "roleattribute" | "category" => {
                count(a, 1..=1)?;
                let kind = match s.key {
                    "typeattribute" | "roleattribute" => Kind::Attr,
                    "typealias" => Kind::Alias,
                    _ => Kind::Item,
                };
                let (t, repeat) = match s.key {
                    "role" | "roleattribute" => (&mut self.roles, sdk >= Sdk(37, 1) && kind == Kind::Item),
                    "category" => (&mut self.cats, false),
                    _ => (&mut self.types, again && kind != Kind::Alias),
                };
                let name = sym(a, 0)?;
                not_reserved(s.key, name, sdk)?;
                t.declare(name, kind, at, repeat, files)
            }
            "user" | "sid" | "sensitivity" => {
                count(a, 1..=1)?;
                let t = match s.key {
                    "user" => &mut self.users,
                    "sid" => &mut self.sids,
                    _ => &mut self.sens,
                };
                not_reserved(s.key, sym(a, 0)?, sdk)?;
                declare(t, sym(a, 0)?, at, files)
            }
            "class" | "common" => {
                count(a, 2..=2)?;
                let name = sym(a, 0)?;
                let mut perms = HashSet::new();
                for n in list(a, 1)? {
                    let perm = n.sym().ok_or("a permission must be a name")?;
                    valid_name(perm)?;
                    // the names of permissions, not of the class
                    not_reserved(s.key, perm, sdk)?;
                    if !perms.insert(perm) {
                        return Err(format!("permission {perm} is there twice"));
                    }
                }
                // a bug of Android 12 and older: such a class is left out without an error
                if perms.len() > 32 && s.key == "class" && sdk < Sdk(33, 0) {
                    return Ok(());
                }
                if s.key == "common" {
                    declare(&mut self.common_names, name, at, files)?;
                    self.commons.insert(name, perms);
                } else {
                    declare(&mut self.class_names, name, at, files)?;
                    self.classes.insert(name, Class { perms, common: None });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Statements that complete declarations: aliases, attribute members, orders.
    fn links(&mut self, s: &'a Stmt<'a>) -> R<()> {
        let a = s.args;
        match s.key {
            "typealiasactual" => {
                count(a, 2..=2)?;
                let (alias, to) = (sym(a, 0)?, sym(a, 1)?);
                let e = self.types.names.get(alias).filter(|e| e.kind == Kind::Alias).ok_or_else(|| format!("{alias} is not a type alias"))?;
                match self.types.names.get(to) {
                    None => return Err(format!("unknown type {to}")),
                    Some(t) if t.kind == Kind::Attr => return Err(format!("{to} is an attribute")),
                    _ => {}
                }
                let id = e.id;
                if let Some(old) = self.types.alias[id].filter(|_| self.sdk >= Sdk(28, 0)) {
                    return Err(format!("{alias} already stands for {old}"));
                }
                self.types.alias[id].get_or_insert(to);
                Ok(())
            }
            "classcommon" => {
                count(a, 2..=2)?;
                let (class, common) = (sym(a, 0)?, sym(a, 1)?);
                if !self.commons.contains_key(common) {
                    return Err(format!("unknown common {common}"));
                }
                let c = self.classes.get_mut(class).ok_or_else(|| format!("unknown class {class}"))?;
                if c.common.replace(common).is_some() {
                    return Err(format!("class {class} already has a common"));
                }
                Ok(())
            }
            "classorder" | "sidorder" | "sensitivityorder" | "categoryorder" => {
                count(a, 1..=1)?;
                let items = list(a, 0)?;
                if items.is_empty() {
                    return Err("empty order".into());
                }
                for n in items {
                    let n = n.sym().ok_or("the order must be a list of names")?;
                    let (known, what) = match s.key {
                        "classorder" => (n == "unordered" || self.classes.contains_key(n), "class"),
                        "sidorder" => (self.sids.contains_key(n), "sid"),
                        "sensitivityorder" => (self.sens.contains_key(n), "sensitivity"),
                        _ => (self.cats.names.contains_key(n), "category"),
                    };
                    if !known {
                        return Err(format!("unknown {what} {n}"));
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Joins the order statements of each kind.
    fn orders(&mut self, stmts: &[&'a Stmt<'a>], fails: &mut Vec<Fail>) {
        for key in ["classorder", "sidorder", "sensitivityorder", "categoryorder"] {
            let names = |s: &&'a Stmt<'a>| list(s.args, 0).unwrap_or(&[]).iter().filter_map(Node::sym).collect::<Vec<&str>>();
            let (at, lists): (Vec<At>, Vec<_>) =
                stmts.iter().filter(|s| s.key == key).map(|s| (s.at, names(s))).filter(|(_, l)| !l.contains(&"unordered")).unzip();
            match join(&lists, self.sdk >= Sdk(36, 0)) {
                Ok(all) => {
                    let places = all.into_iter().enumerate().map(|(i, n)| (n, i));
                    match key {
                        "sensitivityorder" => self.sens_order = places.collect(),
                        "categoryorder" => self.cat_order = places.collect(),
                        _ => {}
                    }
                }
                Err(bad) if bad.is_empty() => fails.extend(at.last().map(|at| Fail { at: *at, text: format!("the {key} statements leave the order open") })),
                Err(bad) => fails.extend(bad.iter().map(|i| Fail { at: at[*i], text: format!("{key}: does not fit to the other {key} statements") })),
            }
        }
    }

    /// Expressions that give the attributes their members.
    fn members(&mut self, s: &'a Stmt<'a>) -> R<()> {
        let (a, at) = (s.args, s.at);
        match s.key {
            "typeattributeset" | "roleattributeset" => {
                count(a, 2..=2)?;
                let t = if s.key == "typeattributeset" { &mut self.types } else { &mut self.roles };
                let id = t.attr(sym(a, 0)?)?;
                let e = match &a[1] {
                    Node::List(l) => l.items.as_slice(),
                    _ => &a[1..2],
                };
                t.resolve(e)?;
                t.exprs[id].push((at, e));
                Ok(())
            }
            "expandtypeattribute" => {
                count(a, 2..=2)?;
                let names = match &a[0] {
                    Node::List(l) => l.items.as_slice(),
                    _ => &a[..1],
                };
                if names.is_empty() {
                    return Err("empty list".into());
                }
                for n in names {
                    self.types.attr(n.sym().ok_or("an attribute must be a name")?)?;
                }
                match sym(a, 1)? {
                    "true" | "false" => Ok(()),
                    v => Err(format!("{v} is neither true nor false")),
                }
            }
            _ => Ok(()),
        }
    }

    /// Roles of users, types of roles, categories of sensitivities.
    fn relations(&mut self, s: &'a Stmt<'a>) -> R<()> {
        let a = s.args;
        match s.key {
            "roletype" => {
                count(a, 2..=2)?;
                self.roles.get(sym(a, 0)?)?;
                self.types.get(sym(a, 1)?)?;
                let (r, t) = (self.roles.set_of(sym(a, 0)?), self.types.set_of(sym(a, 1)?));
                r.iter().for_each(|r| self.role_types[r].or(&t));
                Ok(())
            }
            "userrole" => {
                count(a, 2..=2)?;
                let (u, r) = (sym(a, 0)?, sym(a, 1)?);
                self.user(u)?;
                self.roles.get(r)?;
                let set = self.roles.set_of(r);
                self.user_roles.entry(u).and_modify(|s| s.or(&set)).or_insert(set);
                Ok(())
            }
            "sensitivitycategory" => {
                count(a, 2..=2)?;
                let sens = sym(a, 0)?;
                self.sensitivity(sens)?;
                let set = self.categories(&a[1..2])?;
                self.sens_cats.entry(sens).and_modify(|s| s.or(&set)).or_insert(set);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Levels of the users; contexts are checked against them.
    fn user_levels(&mut self, s: &'a Stmt<'a>) -> R<()> {
        let a = s.args;
        match s.key {
            "userlevel" => {
                count(a, 2..=2)?;
                let u = sym(a, 0)?;
                self.user(u)?;
                self.level(&a[1])?;
                self.user_level.insert(u);
                Ok(())
            }
            "userrange" => {
                count(a, 2..=2)?;
                let u = sym(a, 0)?;
                self.user(u)?;
                let r = self.range(&a[1])?;
                self.user_range.insert(u, r);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn user(&self, u: &str) -> R<()> {
        self.users.contains_key(u).then_some(()).ok_or_else(|| format!("unknown user {u}"))
    }

    fn sensitivity(&self, s: &str) -> R<usize> {
        if !self.sens.contains_key(s) {
            return Err(format!("unknown sensitivity {s}"));
        }
        self.sens_order.get(s).copied().ok_or_else(|| format!("sensitivity {s} is not in the order"))
    }

    /// Categories of a level, numbered by their order.
    fn categories(&self, e: &[Node<'a>]) -> R<Set> {
        let n = self.cat_order.len();
        let place = |c: &Node<'a>| -> R<usize> {
            let c = c.sym().ok_or("a category must be a name")?;
            self.cats.item(c)?;
            self.cat_order.get(c).copied().ok_or_else(|| format!("category {c} is not in the order"))
        };
        if e.first().and_then(Node::sym) == Some("range") {
            count(&e[1..], 2..=2)?;
            let (lo, hi) = (place(&e[1])?, place(&e[2])?);
            if lo > hi {
                return Err("the category range goes backwards".into());
            }
            let mut s = Set::new(n);
            (lo..=hi).for_each(|i| s.insert(i));
            return Ok(s);
        }
        let one = |x: &Node<'a>| match x {
            Node::List(l) => self.categories(&l.items),
            _ => {
                let mut s = Set::new(n);
                s.insert(place(x)?);
                Ok(s)
            }
        };
        match operator(e)? {
            Some(("all", _)) => Ok(Set::full(n)),
            Some(("not", a)) => {
                let mut s = one(&a[0])?;
                s.invert();
                Ok(s)
            }
            Some((op, a)) => {
                let (mut s, t) = (one(&a[0])?, one(&a[1])?);
                match op {
                    "and" => s.and(&t),
                    "or" => s.or(&t),
                    _ => s.xor(&t),
                }
                Ok(s)
            }
            None => {
                let mut s = Set::new(n);
                for x in e {
                    s.or(&one(x)?);
                }
                Ok(s)
            }
        }
    }

    fn level(&self, n: &Node<'a>) -> R<Level> {
        let l = n.list().ok_or_else(|| format!("unknown level {n}"))?;
        count(&l.items, 1..=2)?;
        let name = sym(&l.items, 0)?;
        let sens = self.sensitivity(name)?;
        let cats = match l.items.get(1) {
            Some(Node::List(c)) => self.categories(&c.items)?,
            Some(n) => return Err(format!("the categories {n} must be a list")),
            None => Set::new(self.cat_order.len()),
        };
        let allowed = self.sens_cats.get(name).is_some_and(|a| cats.within(a));
        if !allowed && cats.iter().next().is_some() {
            return Err(format!("sensitivity {name} does not have all these categories"));
        }
        Ok(Level { sens, cats })
    }

    fn range(&self, n: &Node<'a>) -> R<(Level, Level)> {
        let l = n.list().ok_or_else(|| format!("unknown level range {n}"))?;
        count(&l.items, 2..=2)?;
        let (lo, hi) = (self.level(&l.items[0])?, self.level(&l.items[1])?);
        if !hi.dominates(&lo) {
            return Err("the high level does not cover the low one".into());
        }
        Ok((lo, hi))
    }

    fn context(&self, n: &Node<'a>) -> R<()> {
        let Some(l) = n.list() else { return Err(format!("unknown context {n}")) };
        let c = &l.items;
        count(c, 4..=4)?;
        let (u, r, t) = (sym(c, 0)?, sym(c, 1)?, sym(c, 2)?);
        self.user(u)?;
        let role = self.roles.item(r)?;
        let ty = self.types.item(t)?;
        let (lo, hi) = self.range(&c[3])?;
        if !self.user_roles.get(u).is_some_and(|s| s.contains(role)) {
            return Err(format!("user {u} does not have the role {r}"));
        }
        if !self.role_types[role].contains(ty) {
            return Err(format!("role {r} does not have the type {t}"));
        }
        match self.user_range.get(u) {
            Some((ulo, uhi)) if lo.dominates(ulo) && uhi.dominates(&hi) => Ok(()),
            _ => Err(format!("the levels are outside of the range of the user {u}")),
        }
    }

    fn class(&self, c: &str) -> R<&Class<'a>> {
        self.classes.get(c).ok_or_else(|| format!("unknown class {c}"))
    }

    fn permission(&self, class: &str, perm: &str) -> R<()> {
        let c = self.class(class)?;
        if c.perms.contains(perm) || c.common.is_some_and(|m| self.commons[m].contains(perm)) {
            return Ok(());
        }
        // Android 10 and older leave such a permission out
        if self.sdk < Sdk(30, 0) {
            return Ok(());
        }
        Err(format!("class {class} has no permission {perm}"))
    }

    /// `(class (permissions))`
    fn access(&self, n: &Node<'a>) -> R<()> {
        let l = n.list().ok_or_else(|| format!("unknown class permission {n}"))?;
        count(&l.items, 2..=2)?;
        let class = sym(&l.items, 0)?;
        self.class(class)?;
        self.permissions(class, list(&l.items, 1)?)
    }

    fn permissions(&self, class: &str, e: &[Node<'a>]) -> R<()> {
        let args = operator(e)?.map_or(e, |(_, a)| a);
        for n in args {
            match n {
                Node::Sym(p) => self.permission(class, p)?,
                Node::List(l) => self.permissions(class, &l.items)?,
            }
        }
        Ok(())
    }

    /// `(ioctl class (numbers))`, and `nlmsg` since Android 16
    fn access_x(&self, n: &Node<'a>) -> R<()> {
        let l = n.list().ok_or_else(|| format!("unknown extended permission {n}"))?;
        count(&l.items, 3..=3)?;
        let (kind, class) = (sym(&l.items, 0)?, sym(&l.items, 1)?);
        if kind != "ioctl" && !(kind == "nlmsg" && self.sdk >= Sdk(36, 0)) {
            return Err(format!("unknown kind of extended permission {kind}"));
        }
        self.class(class)?;
        let c = self.class(class)?;
        if !c.perms.contains(kind) && !c.common.is_some_and(|m| self.commons[m].contains(kind)) {
            return Err(format!("class {class} has no permission {kind}"));
        }
        numbers(list(&l.items, 2)?)
    }

    fn rules(&mut self, s: &'a Stmt<'a>) -> R<()> {
        let a = s.args;
        match s.key {
            k if ACCESS.contains(&k) || ACCESS_X.contains(&k) => {
                count(a, 3..=3)?;
                self.types.get(sym(a, 0)?)?;
                let target = sym(a, 1)?;
                let word = target == "self" || (self.sdk >= Sdk(36, 0) && matches!(target, "notself" | "other"));
                if !word {
                    self.types.get(target)?;
                }
                if ACCESS.contains(&k) {
                    self.access(&a[2])
                } else {
                    self.access_x(&a[2])
                }
            }
            "typetransition" | "typechange" | "typemember" => {
                let named = s.key == "typetransition" && a.len() == 5;
                count(a, if named { 5..=5 } else { 4..=4 })?;
                self.types.get(sym(a, 0)?)?;
                if sym(a, 1)? != "self" {
                    self.types.get(sym(a, 1)?)?;
                }
                self.class(sym(a, 2)?)?;
                if named {
                    text(a.get(3))?;
                }
                self.types.item(sym(a, a.len() - 1)?).map(drop)
            }
            "typepermissive" | "typeneveraudit" if known_since(s.key) <= self.sdk => {
                count(a, 1..=1)?;
                self.types.get(sym(a, 0)?).map(drop)
            }
            "typebounds" => {
                count(a, 2..=2)?;
                self.types.item(sym(a, 0)?)?;
                self.types.item(sym(a, 1)?).map(drop)
            }
            "sidcontext" => {
                count(a, 2..=2)?;
                let sid = sym(a, 0)?;
                if !self.sids.contains_key(sid) {
                    return Err(format!("unknown sid {sid}"));
                }
                self.context(&a[1])
            }
            "fsuse" => {
                count(a, 3..=3)?;
                if !matches!(sym(a, 0)?, "xattr" | "task" | "trans") {
                    return Err(format!("unknown kind {}", a[0]));
                }
                text(a.get(1))?;
                self.context(&a[2])
            }
            "genfscon" => {
                count(a, 3..=4)?;
                text(a.first())?;
                text(a.get(1))?;
                if a.len() == 4 && self.sdk < Sdk(33, 0) {
                    return Err("a file type is only allowed since Android 13".into());
                }
                if a.len() == 4 {
                    // the compiler looks the class of the file type up
                    let class = match sym(a, 2)? {
                        "any" => None,
                        "file" => Some("file"),
                        "dir" => Some("dir"),
                        "char" => Some("chr_file"),
                        "block" => Some("blk_file"),
                        "socket" => Some("sock_file"),
                        "pipe" => Some("fifo_file"),
                        "symlink" => Some("lnk_file"),
                        k => return Err(format!("unknown file type {k}")),
                    };
                    class.map(|c| self.class(c)).transpose()?;
                }
                self.context(&a[a.len() - 1])
            }
            "mlsconstrain" => {
                count(a, 2..=2)?;
                self.access(&a[0])?;
                self.constraint(&a[1])
            }
            "policycap" => {
                count(a, 1..=1)?;
                let name = sym(a, 0)?;
                valid_name(name)?;
                match CAPABILITIES.iter().find(|c| c.0 == name) {
                    Some((_, since)) if *since <= self.sdk => Ok(()),
                    Some(_) => Err(format!("this Android release does not know the policy capability {name}")),
                    None => Err(format!("unknown policy capability {name}")),
                }
            }
            "handleunknown" => match sym(a, 0)? {
                "allow" | "deny" | "reject" => count(a, 1..=1),
                v => Err(format!("{v} is not one of allow, deny, reject")),
            },
            "mls" => match sym(a, 0)? {
                "true" | "false" => count(a, 1..=1),
                v => Err(format!("{v} is neither true nor false")),
            },
            k if (KNOWN.contains(&k) || UNSUPPORTED.contains(&k)) && known_since(k) <= self.sdk => Ok(()),
            // a note about the source of the lines below, as the policy tools write it
            "<src_info>" => Ok(()),
            _ => Err("unknown statement".into()),
        }
    }

    fn constraint(&self, n: &Node<'a>) -> R<()> {
        let l = n.list().ok_or("a constraint must be a list")?;
        let e = &l.items;
        let op = sym(e, 0)?;
        match op {
            "and" | "or" => {
                count(&e[1..], 2..=2)?;
                self.constraint(&e[1])?;
                self.constraint(&e[2])
            }
            "not" => {
                count(&e[1..], 1..=1)?;
                self.constraint(&e[1])
            }
            "eq" | "neq" | "dom" | "domby" | "incomp" => {
                count(&e[1..], 2..=2)?;
                let left = sym(e, 1)?;
                let set = matches!(left, "u1" | "u2" | "r1" | "r2" | "t1" | "t2");
                let level = matches!(left, "l1" | "l2" | "h1" | "h2");
                if !set && !level {
                    return Err(format!("unknown operand {left}"));
                }
                if !matches!(op, "eq" | "neq") && !(level || matches!(left, "r1")) {
                    return Err(format!("{op} cannot compare {left}"));
                }
                let right = match &e[2] {
                    Node::List(l) => l.items.as_slice(),
                    _ => &e[2..3],
                };
                if let [Node::Sym(r)] = right {
                    let pair = match left {
                        "u1" => *r == "u2",
                        "r1" => *r == "r2",
                        "t1" => *r == "t2",
                        "l1" => matches!(*r, "l2" | "h1" | "h2"),
                        "l2" => *r == "h2",
                        "h1" => matches!(*r, "l2" | "h2"),
                        _ => false,
                    };
                    if pair {
                        return Ok(());
                    }
                }
                if level {
                    return Err(format!("{left} cannot be compared with {}", e[2]));
                }
                for n in right {
                    let n = n.sym().ok_or("a name is needed")?;
                    match &left[..1] {
                        "u" => self.user(n)?,
                        "r" => drop(self.roles.get(n)?),
                        _ => drop(self.types.get(n)?),
                    }
                }
                Ok(())
            }
            _ => Err(format!("unknown operator {op}")),
        }
    }

    /// Checks that need the whole policy.
    fn whole(&self, stmts: &[Stmt<'a>], opts: &Optionals, fails: &mut Vec<Fail>) {
        let mut ordered: HashSet<(&str, &str)> = HashSet::new();
        for s in stmts.iter().filter(|s| opts.active(s.at.opt) && s.key.ends_with("order")) {
            if let Ok(l) = list(s.args, 0) {
                ordered.extend(l.iter().filter_map(Node::sym).map(|n| (s.key, n)));
            }
        }
        let mut double = Vec::new();
        let mut lost = |names: &Names<'a>, order: &str, what: &str| {
            for (n, at) in names.iter().filter(|(n, _)| !ordered.contains(&(order, **n))) {
                fails.push(Fail { at: *at, text: format!("{what} {n} is not in {order}") });
            }
        };
        let mut once: HashMap<(&str, &str), At> = HashMap::new();
        for s in stmts.iter().filter(|s| opts.active(s.at.opt) && matches!(s.key, "sidcontext" | "mls" | "handleunknown" | "policycap")) {
            let name = if matches!(s.key, "sidcontext" | "policycap") { sym(s.args, 0).unwrap_or("") } else { "" };
            if s.key == "policycap" && self.sdk >= Sdk(36, 1) {
                continue;
            }
            if let Some(old) = once.insert((s.key, name), s.at) {
                once.insert((s.key, name), old);
                double.push(Fail { at: s.at, text: format!("{} {name} is already set in {}:{}", s.key, self.files[old.file].name, old.line) });
            }
        }
        for (n, at) in self.sids.iter().filter(|(n, _)| self.sdk < Sdk(30, 0) && !once.contains_key(&("sidcontext", **n))) {
            double.push(Fail { at: *at, text: format!("sid {n} has no context, Android 10 and older need one") });
        }
        for (n, e) in self.types.names.iter().filter(|(_, e)| e.kind == Kind::Alias && self.types.alias[e.id].is_none()) {
            double.push(Fail { at: e.at, text: format!("alias {n} stands for nothing") });
        }
        lost(&self.class_names, "classorder", "class");
        lost(&self.sids, "sidorder", "sid");
        lost(&self.sens, "sensitivityorder", "sensitivity");
        let cats: Names = self.cats.names.iter().map(|(n, e)| (*n, e.at)).collect();
        lost(&cats, "categoryorder", "category");
        fails.append(&mut double);
        for (n, at) in &self.users {
            if !self.user_range.contains_key(n) {
                fails.push(Fail { at: *at, text: format!("user {n} has no range") });
            }
            if !self.user_level.contains(n) {
                fails.push(Fail { at: *at, text: format!("user {n} has no level") });
            }
        }
        for (n, c) in &self.classes {
            if c.perms.len() + c.common.map_or(0, |m| self.commons[m].len()) > 32 {
                fails.push(Fail { at: self.class_names[n], text: format!("class {n} has more than 32 permissions") });
            }
        }
    }

    /// Two rules that give different answers to the same question.
    fn conflicts(&self, stmts: &'a [Stmt<'a>], opts: &Optionals, fails: &mut Vec<Fail>) {
        // statement, class, file name -> (source, target) -> result and where it was set
        type Seen = HashMap<(usize, usize), (usize, At)>;
        let mut types: HashMap<(&str, &str, &str), Seen> = HashMap::new();
        let mut labels: HashMap<(&str, &str, &str), (String, At)> = HashMap::new();
        for s in stmts.iter().filter(|s| opts.active(s.at.opt)) {
            let a = s.args;
            match s.key {
                "typetransition" | "typechange" | "typemember" => {
                    let (Ok(src), Ok(tgt), Ok(class)) = (sym(a, 0), sym(a, 1), sym(a, 2)) else { continue };
                    let Ok(to) = self.types.item(sym(a, a.len() - 1).unwrap_or("")) else { continue };
                    // the name "*" means any name
                    let name = if a.len() == 5 { text(a.get(3)).ok().filter(|n| *n != "*").unwrap_or("") } else { "" };
                    let seen = types.entry((s.key, class, name)).or_default();
                    let src = self.types.set_of(src);
                    let targets = (tgt != "self").then(|| self.types.set_of(tgt));
                    let mut put = |x: usize, y: usize| match seen.get(&(x, y)) {
                        Some((old, at)) if *old != to => Some((x, y, *old, *at)),
                        Some(_) => None,
                        None => {
                            seen.insert((x, y), (to, s.at));
                            None
                        }
                    };
                    let hit = match &targets {
                        None => src.iter().find_map(|x| put(x, x)),
                        Some(t) => src.iter().find_map(|x| t.iter().find_map(|y| put(x, y))),
                    };
                    if let Some((x, y, old, at)) = hit {
                        let i = &self.types.items;
                        fails.push(Fail {
                            at: s.at,
                            text: format!("{}: {} {} {class} gives {} here but {} in {}:{}", s.key, i[x], i[y], i[to], i[old], self.files[at.file].name, at.line),
                        });
                    }
                }
                // Android 13 finds these too, but goes on; Android 8 does not look for them
                "genfscon" | "fsuse" if self.sdk >= Sdk(28, 0) && self.sdk.0 != 33 => {
                    let last = a[a.len() - 1].to_string();
                    let (Ok(x), Ok(y)) = (text(a.first()), text(a.get(1))) else { continue };
                    let key = (s.key, x, y);
                    let value = last;
                    match labels.get(&key) {
                        Some((old, at)) if *old != value => fails.push(Fail {
                            at: s.at,
                            text: format!("{}: {x} {y} is {value} here but {old} in {}:{}", s.key, self.files[at.file].name, at.line),
                        }),
                        Some(_) => {}
                        None => drop(labels.insert(key, (value, s.at))),
                    }
                }
                _ => {}
            }
        }
    }
}

/// Statements handled before the rules.
const KNOWN: &[&str] = &[
    "type", "typeattribute", "typealias", "typealiasactual", "typeattributeset", "expandtypeattribute", "role", "roleattribute",
    "roleattributeset", "roletype", "user", "userrole", "userlevel", "userrange", "class", "common", "classcommon", "classorder",
    "sid", "sidorder", "sensitivity", "sensitivityorder", "sensitivitycategory", "category", "categoryorder",
];

/// Numbers of an extended permission: 0 to 0xffff, ranges, and operators.
fn numbers(e: &[Node]) -> R<()> {
    let one = |n: &Node| -> R<u32> {
        let s = n.sym().ok_or("a number is needed")?;
        let v = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) => u32::from_str_radix(h, 16),
            None if s.len() > 1 && s.starts_with('0') => u32::from_str_radix(s, 8),
            None => s.parse(),
        };
        v.ok().filter(|v| *v <= 0xffff).ok_or_else(|| format!("{s} is not a number up to 0xffff"))
    };
    if e.first().and_then(Node::sym) == Some("range") {
        count(&e[1..], 2..=2)?;
        if one(&e[1])? > one(&e[2])? {
            return Err("the range goes backwards".into());
        }
        return Ok(());
    }
    for n in operator(e)?.map_or(e, |(_, a)| a) {
        match n {
            Node::List(l) => numbers(&l.items)?,
            _ => drop(one(n)?),
        }
    }
    Ok(())
}
