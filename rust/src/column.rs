//! Arrow buffers of one column, filled a row at a time.

/// What a column holds, which sets the layout of its buffers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Float64,
    Int64,
    Int32,
    Bool,
    /// UTF-8 text: 32-bit offsets, with the bytes in [`Column::text`].
    Text,
}

/// The buffers of an Arrow array of a fixed number of rows. Every row starts out valid and zero.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Column {
    kind: Kind,
    validity: Vec<u8>,
    data: Vec<u8>,
    text: Vec<u8>,
    nulls: usize,
}

impl Column {
    pub fn new(kind: Kind, rows: usize) -> Self {
        let bitmap = rows.div_ceil(8);
        let width = match kind {
            Kind::Float64 | Kind::Int64 => 8 * rows,
            Kind::Int32 => 4 * rows,
            Kind::Bool => bitmap,
            Kind::Text => 4 * (rows + 1),
        };
        Column {
            kind,
            validity: vec![0xFF; bitmap],
            data: vec![0; width],
            text: Vec::new(),
            nulls: 0,
        }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The validity bitmap, or `None` where no row is null.
    pub fn validity(&self) -> Option<&[u8]> {
        (self.nulls > 0).then_some(self.validity.as_slice())
    }

    /// The values, or the offsets of a text column.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The bytes of a text column.
    pub fn text(&self) -> Option<&[u8]> {
        (self.kind == Kind::Text).then_some(self.text.as_slice())
    }

    pub fn nulls(&self) -> usize {
        self.nulls
    }

    pub fn set_null(&mut self, row: usize) {
        self.validity[row / 8] &= !(1 << (row % 8));
        self.nulls += 1;
    }

    pub fn set_f64(&mut self, row: usize, value: f64) {
        self.data[8 * row..8 * row + 8].copy_from_slice(&value.to_le_bytes());
    }

    pub fn set_i64(&mut self, row: usize, value: i64) {
        self.data[8 * row..8 * row + 8].copy_from_slice(&value.to_le_bytes());
    }

    pub fn set_i32(&mut self, row: usize, value: i32) {
        self.data[4 * row..4 * row + 4].copy_from_slice(&value.to_le_bytes());
    }

    pub fn set_bool(&mut self, row: usize, value: bool) {
        if value {
            self.data[row / 8] |= 1 << (row % 8);
        }
    }

    /// Appends the text of a row. `false`, with nothing appended, where 32-bit offsets cannot reach its end.
    #[must_use]
    pub fn push_text(&mut self, value: &[u8]) -> bool {
        if self.text.len() + value.len() > i32::MAX as usize {
            return false;
        }
        self.text.extend_from_slice(value);
        true
    }

    /// Ends a row of a text column, which every row needs, null or not, and in order.
    pub fn end_text(&mut self, row: usize) {
        let end = self.text.len() as i32;
        self.data[4 * (row + 1)..4 * (row + 2)].copy_from_slice(&end.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_numbers() {
        let mut floats = Column::new(Kind::Float64, 2);
        floats.set_f64(1, 1.5);
        assert_eq!(
            floats.data(),
            [0f64.to_le_bytes(), 1.5f64.to_le_bytes()].concat()
        );
        assert_eq!(
            (floats.validity(), floats.text(), floats.nulls()),
            (None, None, 0)
        );

        let mut ints = Column::new(Kind::Int64, 2);
        ints.set_i64(0, -2);
        assert_eq!(
            ints.data(),
            [(-2i64).to_le_bytes(), 0i64.to_le_bytes()].concat()
        );
        assert_eq!(ints.kind(), Kind::Int64);

        let mut days = Column::new(Kind::Int32, 2);
        days.set_i32(1, -7);
        assert_eq!(
            days.data(),
            [0i32.to_le_bytes(), (-7i32).to_le_bytes()].concat()
        );
    }

    #[test]
    fn test_bools_are_bits() {
        let mut bools = Column::new(Kind::Bool, 10);
        bools.set_bool(0, true);
        bools.set_bool(1, false);
        bools.set_bool(9, true);
        assert_eq!(bools.data(), [0b0000_0001, 0b0000_0010]);
    }

    #[test]
    fn test_nulls_clear_validity_bits() {
        let mut column = Column::new(Kind::Int64, 9);
        assert_eq!(column.validity(), None);
        column.set_null(1);
        column.set_null(8);
        assert_eq!(
            column.validity(),
            Some([0b1111_1101, 0b1111_1110].as_slice())
        );
        assert_eq!(column.nulls(), 2);
    }

    #[test]
    fn test_text_offsets() {
        let mut column = Column::new(Kind::Text, 3);
        assert!(column.push_text("héllo".as_bytes()));
        column.end_text(0);
        column.set_null(1);
        column.end_text(1);
        assert!(column.push_text(b""));
        column.end_text(2);
        let offsets: Vec<i32> = column
            .data()
            .chunks(4)
            .map(|bytes| i32::from_le_bytes(bytes.try_into().unwrap()))
            .collect();
        assert_eq!(offsets, [0, 6, 6, 6]);
        assert_eq!(column.text(), Some("héllo".as_bytes()));
        assert_eq!(column.nulls(), 1);
    }

    #[test]
    fn test_empty() {
        let column = Column::new(Kind::Text, 0);
        assert_eq!(column.data(), 0i32.to_le_bytes());
        assert_eq!(Column::new(Kind::Bool, 0).data(), [0u8; 0]);
    }
}
