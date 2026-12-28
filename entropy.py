from argparse import ArgumentParser
from pathlib import Path
from math import log2

class Entropy:
    def __init__(self) -> None:
        self.entropy: float = 0.0

    def calculate_from_string(self, string: str) -> float:
        """
        Calculate the Shannon entropy of a string.

        Formula:
            H(X) = -sum( p(x_i) * log2(p(x_i)) )

        Where:
            - X is the input string
            - x_i is each character
            - p(x_i) is the probability of character x_i
        """
        occurrences: dict[str, int] = {} # dict[character, count]
        str_len: int = len(string)       # length of the given string
        self.entropy = 0.0

        for char in string:
            occurrences[char] = occurrences.get(char, 0) + 1 # increment count or add new char

        # Shannon entropy applied
        for occurrence in occurrences.values():
            p = occurrence / str_len      # p(x_i)
            self.entropy -= p * log2(p)   # -sum() and p(x_i) * log2(p(x_i))
        
        return round(self.entropy, 4) 

    def calculate_from_file(self, path: str) -> float:
        """
        Calculate the Shannon entropy of a file bytes sequence.

        Formula:
            H(X) = -sum( p(x_i) * log2(p(x_i)) )

        Where:
            - X is the input byte sequence 
            - x_i is each unique byte value in the sequence (from 0x00 to 0xFF)
            - p(x_i) is the probability of byte x_i in the sequence
        """
        occurrences: list[int] = [0] * 256 # there are 256 possible byte values, each position will store the count of the value
        self.entropy: float = 0.0
        total_bytes_len: int = 0           # total length of the sequence
        CHUNK_SIZE: int = 4096             # size of the bytes chunk

        with open(path, "rb") as file:
            while chunk := file.read(CHUNK_SIZE): # read n bytes until the end of sequence; this will avoid to saturate memory when reading large files
                for byte in chunk:
                    occurrences[byte] += 1        # increment count; each byte could be 0 to 255, so it is an index itself and the integer at its position is the count
                total_bytes_len += len(chunk)

        for occurrence in occurrences:
            if occurrence > 0:                   # avoid zero in the operations
                p = occurrence / total_bytes_len # p(x_i)
                self.entropy -= p * log2(p)      #-sum() and p(x_i) * log2(p(x_i))
        
        return round(self.entropy, 4)

if __name__ == "__main__":
    parser = ArgumentParser(description="Shannon's entropy.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-s", "--string", type=str, help="Calculate entropy of given string.")
    group.add_argument("-f", "--file", type=Path, help="Calculate entropy of given file.")
    args = parser.parse_args()

    entropy = Entropy()

    if args.string:
        print(entropy.calculate_from_string(args.string))

    elif args.file:
        filename = args.file
        path = Path(filename).expanduser().resolve()

        if not path.exists():
            print(f"file not found: '{filename}'")
            exit(1)
        if not path.is_file():
            print(f"not a regular file: '{filename}'")
            exit(1)
        
        print(entropy.calculate_from_file(path))
