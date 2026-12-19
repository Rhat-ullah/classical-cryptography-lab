
// ==========================================
// CLASSICAL CRYPTOGRAPHY LAB
// JavaScript Functions for Four Classical Ciphers
// ==========================================


// ------------------------------------------
// 1. CAESAR CIPHER
// ------------------------------------------

function caesarEncrypt(text, key) {
    key = Number(key);

    return text.replace(/[a-z]/gi, function (char) {
        let base = char === char.toUpperCase() ? 65 : 97;

        return String.fromCharCode(
            ((char.charCodeAt(0) - base + key % 26 + 26) % 26) + base
        );
    });
}

function caesarDecrypt(text, key) {
    return caesarEncrypt(text, -Number(key));
}


// ------------------------------------------
// 2. VIGENERE CIPHER
// ------------------------------------------

function vigenereProcess(text, key, decrypt = false) {
    key = key.toUpperCase().replace(/[^A-Z]/g, "");

    if (!key) {
        throw new Error("Please enter a valid alphabetic keyword.");
    }

    let keyIndex = 0;

    return text.replace(/[a-z]/gi, function (char) {
        let isUpper = char === char.toUpperCase();
        let base = isUpper ? 65 : 97;

        let shift = key.charCodeAt(keyIndex % key.length) - 65;

        if (decrypt) {
            shift = -shift;
        }

        keyIndex++;

        return String.fromCharCode(
            ((char.charCodeAt(0) - base + shift + 26) % 26) + base
        );
    });
}

function vigenereEncrypt(text, key) {
    return vigenereProcess(text, key, false);
}

function vigenereDecrypt(text, key) {
    return vigenereProcess(text, key, true);
}


// ------------------------------------------
// 3. PLAYFAIR CIPHER
// ------------------------------------------

function createPlayfairMatrix(key) {
    key = key.toUpperCase().replace(/J/g, "I");

    let alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ";
    let letters = [];

    for (let char of key + alphabet) {
        if (/[A-Z]/.test(char) && !letters.includes(char)) {
            letters.push(char);
        }
    }

    let matrix = [];

    for (let i = 0; i < 5; i++) {
        matrix.push(letters.slice(i * 5, i * 5 + 5));
    }

    return matrix;
}

function findPlayfairPosition(matrix, letter) {
    if (letter === "J") {
        letter = "I";
    }

    for (let row = 0; row < 5; row++) {
        for (let col = 0; col < 5; col++) {
            if (matrix[row][col] === letter) {
                return [row, col];
            }
        }
    }

    throw new Error("Invalid letter in Playfair cipher.");
}

function preparePlayfairText(text) {
    text = text.toUpperCase().replace(/J/g, "I").replace(/[^A-Z]/g, "");

    let pairs = [];
    let i = 0;

    while (i < text.length) {
        let first = text[i];
        let second = text[i + 1];

        if (!second) {
            pairs.push(first + (first === "X" ? "Q" : "X"));
            i++;
        } else if (first === second) {
            pairs.push(first + (first === "X" ? "Q" : "X"));
            i++;
        } else {
            pairs.push(first + second);
            i += 2;
        }
    }

    return pairs;
}

function playfairProcess(text, key, decrypt = false) {
    let matrix = createPlayfairMatrix(key);
    let pairs = preparePlayfairText(text);

    let result = "";

    for (let pair of pairs) {
        let [r1, c1] = findPlayfairPosition(matrix, pair[0]);
        let [r2, c2] = findPlayfairPosition(matrix, pair[1]);

        if (r1 === r2) {
            let shift = decrypt ? 4 : 1;

            result += matrix[r1][(c1 + shift) % 5];
            result += matrix[r2][(c2 + shift) % 5];

        } else if (c1 === c2) {
            let shift = decrypt ? 4 : 1;

            result += matrix[(r1 + shift) % 5][c1];
            result += matrix[(r2 + shift) % 5][c2];

        } else {
            result += matrix[r1][c2];
            result += matrix[r2][c1];
        }
    }

    return result;
}

function playfairEncrypt(text, key) {
    return playfairProcess(text, key, false);
}

function playfairDecrypt(text, key) {
    return playfairProcess(text, key, true);
}


// ------------------------------------------
// 4. HILL CIPHER (2 x 2 MATRIX)
// ------------------------------------------

function mod26(number) {
    return ((number % 26) + 26) % 26;
}

function gcd(a, b) {
    a = Math.abs(a);
    b = Math.abs(b);

    while (b !== 0) {
        let temp = b;
        b = a % b;
        a = temp;
    }

    return a;
}

function getHillKey(key) {
    let numbers = key.match(/-?\d+/g);

    if (!numbers || numbers.length !== 4) {
        throw new Error(
            "Enter exactly four numbers for the 2x2 key matrix."
        );
    }

    let matrix = numbers.map(Number);

    let a = matrix[0];
    let b = matrix[1];
    let c = matrix[2];
    let d = matrix[3];

    let determinant = mod26(a * d - b * c);

    if (gcd(determinant, 26) !== 1) {
        throw new Error(
            "Invalid key matrix. Its determinant must have a modular inverse modulo 26."
        );
    }

    return {
        a: mod26(a),
        b: mod26(b),
        c: mod26(c),
        d: mod26(d),
        determinant: determinant
    };
}

function modInverse(number, modulus) {
    number = mod26(number);

    for (let i = 1; i < modulus; i++) {
        if ((number * i) % modulus === 1) {
            return i;
        }
    }

    throw new Error("Modular inverse does not exist.");
}

function hillEncrypt(text, key) {
    let matrix = getHillKey(key);

    let cleanText = text.toUpperCase().replace(/[^A-Z]/g, "");

    if (cleanText.length % 2 !== 0) {
        cleanText += "X";
    }

    let result = "";

    for (let i = 0; i < cleanText.length; i += 2) {
        let x = cleanText.charCodeAt(i) - 65;
        let y = cleanText.charCodeAt(i + 1) - 65;

        let first = mod26(matrix.a * x + matrix.b * y);
        let second = mod26(matrix.c * x + matrix.d * y);

        result += String.fromCharCode(first + 65);
        result += String.fromCharCode(second + 65);
    }

    return result;
}

function hillDecrypt(text, key) {
    let matrix = getHillKey(key);

    let cleanText = text.toUpperCase().replace(/[^A-Z]/g, "");

    if (cleanText.length % 2 !== 0) {
        throw new Error("Ciphertext must contain an even number of letters.");
    }

    let determinantInverse = modInverse(
        matrix.determinant,
        26
    );

    let invA = mod26(determinantInverse * matrix.d);
    let invB = mod26(-determinantInverse * matrix.b);
    let invC = mod26(-determinantInverse * matrix.c);
    let invD = mod26(determinantInverse * matrix.a);

    let result = "";

    for (let i = 0; i < cleanText.length; i += 2) {
        let x = cleanText.charCodeAt(i) - 65;
        let y = cleanText.charCodeAt(i + 1) - 65;

        let first = mod26(invA * x + invB * y);
        let second = mod26(invC * x + invD * y);

        result += String.fromCharCode(first + 65);
        result += String.fromCharCode(second + 65);
    }

    return result;
}
