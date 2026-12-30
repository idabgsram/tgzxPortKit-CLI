//! The order of classes, sids, sensitivities and categories. A policy may give it in several
//! lists; together they must describe exactly one order.

/// Joins the lists. Err: the lists that do not fit, by their place in `lists`. An empty Err
/// means that the lists leave more than one order open.
/// `strict`: the rules since Android 16.
pub fn join<'a>(lists: &[Vec<&'a str>], strict: bool) -> Result<Vec<&'a str>, Vec<usize>> {
    let mut all: Vec<&'a str> = Vec::new();
    let mut open: Vec<usize> = (0..lists.len()).collect();
    while !open.is_empty() {
        let before = open.len();
        // a list that does not fit yet may fit after another one
        open.retain(|i| {
            let add = if strict { add } else { add_old };
            !add(&mut all, &lists[*i])
        });
        if open.len() == before {
            return Err(open);
        }
    }
    if strict && !certain(&all, lists) {
        return Err(Vec::new());
    }
    Ok(all)
}

/// Puts names in front of `at`. False if one of them already has its place.
fn put<'a>(all: &mut Vec<&'a str>, at: usize, names: &[&'a str]) -> bool {
    for (i, n) in names.iter().enumerate() {
        if all.contains(n) {
            return false;
        }
        all.insert(at + i, n);
    }
    true
}

/// New names go right before the next name both lists have, or behind the last one.
fn add<'a>(all: &mut Vec<&'a str>, list: &[&'a str]) -> bool {
    if all.is_empty() {
        return put(all, 0, list);
    }
    let (mut at, mut waiting) = (0, 0);
    for (i, n) in list.iter().enumerate() {
        if at == all.len() {
            break;
        }
        let Some(p) = all[at..].iter().position(|o| o == n) else { continue };
        if !put(all, at + p, &list[waiting..i]) {
            return false;
        }
        at += p + (i - waiting) + 1;
        waiting = i + 1;
    }
    let rest = &list[waiting..];
    rest.is_empty() || (at == all.len() && put(all, at, rest))
}

/// The same for Android 15 and older.
fn add_old<'a>(all: &mut Vec<&'a str>, list: &[&'a str]) -> bool {
    if all.is_empty() {
        return put(all, 0, list);
    }
    let find = |v: &[&str], from: usize, n: &str| v.get(from..).and_then(|v| v.iter().position(|x| *x == n)).map(|p| from + p);
    let Some((mut n, mut o)) = list.iter().enumerate().find_map(|(i, x)| Some((i, find(all, 0, x)?))) else { return false };
    if n != 0 && o != 0 {
        return false;
    }
    if !put(all, 0, &list[..n]) {
        return false;
    }
    o += n + 1;
    n += 1;
    while n < list.len() && o < all.len() {
        if list[n] == all[o] {
            n += 1;
            o += 1;
        } else if let Some(m) = find(list, n + 1, all[o]) {
            if !put(all, o, &list[n..m]) {
                return false;
            }
            o += m - n + 1;
            n = m + 1;
        } else if let Some(m) = find(all, o + 1, list[n]) {
            o = m + 1;
            n += 1;
        } else {
            return false;
        }
    }
    let end = all.len();
    put(all, end, &list[n..])
}

/// Whether a list confirms every pair of neighbours, and the first and the last name.
fn certain(all: &[&str], lists: &[Vec<&str>]) -> bool {
    let side = |v: &[&str], i: usize| (i.checked_sub(1).map(|p| v[p].to_string()), v.get(i + 1).map(|n| n.to_string()));
    all.iter().enumerate().all(|(i, n)| {
        let (before, after) = side(all, i);
        let seen: Vec<_> = lists.iter().filter_map(|l| Some(side(l, l.iter().position(|x| x == n)?))).collect();
        seen.iter().any(|s| s.0 == before) && seen.iter().any(|s| s.1 == after)
    })
}
