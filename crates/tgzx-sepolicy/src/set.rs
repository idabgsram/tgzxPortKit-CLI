//! Fixed-size set of small numbers (types, roles, categories).

#[derive(Clone, PartialEq, Debug)]
pub struct Set {
    w: Vec<u64>,
    n: usize,
}

impl Set {
    pub fn new(n: usize) -> Set {
        Set { w: vec![0; n.div_ceil(64)], n }
    }

    pub fn full(n: usize) -> Set {
        let mut s = Set::new(n);
        s.invert();
        s
    }

    pub fn insert(&mut self, i: usize) {
        self.w[i / 64] |= 1 << (i % 64);
    }

    pub fn contains(&self, i: usize) -> bool {
        self.w[i / 64] >> (i % 64) & 1 == 1
    }

    pub fn or(&mut self, o: &Set) {
        self.w.iter_mut().zip(&o.w).for_each(|(a, b)| *a |= b);
    }

    pub fn and(&mut self, o: &Set) {
        self.w.iter_mut().zip(&o.w).for_each(|(a, b)| *a &= b);
    }

    pub fn xor(&mut self, o: &Set) {
        self.w.iter_mut().zip(&o.w).for_each(|(a, b)| *a ^= b);
    }

    pub fn invert(&mut self) {
        self.w.iter_mut().for_each(|a| *a = !*a);
        if let (r @ 1.., Some(l)) = (self.n % 64, self.w.last_mut()) {
            *l &= (1 << r) - 1;
        }
    }

    /// Is every member also in `o`?
    pub fn within(&self, o: &Set) -> bool {
        self.w.iter().zip(&o.w).all(|(a, b)| a & !b == 0)
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.w.iter().enumerate().flat_map(|(i, w)| {
            let mut w = *w;
            std::iter::from_fn(move || {
                (w != 0).then(|| {
                    let b = w.trailing_zeros() as usize;
                    w &= w - 1;
                    i * 64 + b
                })
            })
        })
    }
}
