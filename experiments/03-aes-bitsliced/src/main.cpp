#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <cstdint>
#include <algorithm>
#include <random>
#include <sstream>

#ifdef _WIN64
#include <direct.h>
#define CREATE_DIR(dir) _mkdir(dir)
#else
#include <sys/stat.h>
#define CREATE_DIR(dir) mkdir(dir, 0755)
#endif

#include "aes_bit_sliced.h"
#include "slicing.h"
#include "key_expansion.h"
#include "add_round_key.h"
#include "shift_rows.h"
#include "mix_columns.h"
#include "sbox.h"
#include "large_file_aes_encryptor.h"

using namespace std;
using namespace std::chrono;

class BitSlicedAESUtils
{
public:
	static void GenerateRandomBytes(uint8_t* buffer, size_t length)
	{
		static random_device rd;
		static mt19937 gen(rd());
		static uniform_int_distribution<unsigned int> dis(0, 255);

		for (size_t i = 0; i < length; ++i)
		{
			buffer[i] = static_cast<uint8_t>(dis(gen));
		}
	}

	static string BytesToHex(const vector<uint8_t>& bytes)
	{
		stringstream ss;
		ss << hex << setfill('0');
		for (uint8_t b : bytes)
		{
			ss << setw(2) << static_cast<int>(b);
		}
		return ss.str();
	}

	static vector<uint8_t> PKCS7Padding(const vector<uint8_t>& data)
	{
		size_t block_size = 16;
		size_t padding_len = block_size - (data.size() % block_size);
		if (padding_len == 0)
			padding_len = block_size;

		vector<uint8_t> padded_data = data;
		padded_data.insert(padded_data.end(), padding_len, static_cast<uint8_t>(padding_len));
		return padded_data;
	}

	static vector<uint8_t> ReadFile(const string& filename)
	{
		ifstream file(filename, ios::binary);
		if (!file)
		{
			throw runtime_error("Cannot open file: " + filename);
		}

		file.seekg(0, ios::end);
		size_t size = static_cast<size_t>(file.tellg());
		file.seekg(0, ios::beg);

		vector<uint8_t> buffer(size);
		if (!file.read(reinterpret_cast<char*>(buffer.data()), size))
		{
			throw runtime_error("Failed to read file: " + filename);
		}

		return buffer;
	}

	static void WriteFile(const string& filename, const vector<uint8_t>& data)
	{
		ofstream file(filename, ios::binary);
		if (!file)
		{
			throw runtime_error("Cannot create file: " + filename);
		}

		if (!file.write(reinterpret_cast<const char*>(data.data()), data.size()))
		{
			throw runtime_error("Failed to write file: " + filename);
		}
	}

	static vector<string> SplitString(const string& str)
	{
		vector<string> result;
		istringstream iss(str);
		string token;
		while (iss >> token)
		{
			result.push_back(token);
		}
		return result;
	}

	static string GetFileName(const string& filepath)
	{
		size_t lastSlash = filepath.find_last_of("/\\");
		if (lastSlash != string::npos)
		{
			return filepath.substr(lastSlash + 1);
		}
		return filepath;
	}

	static bool CreateDirectory(const string& dir)
	{
		return CREATE_DIR(dir.c_str()) == 0;
	}
};

class BitSlicedAES128_ECB_Large
{
private:
	array<u8, 16> key;

public:
	BitSlicedAES128_ECB_Large(const uint8_t* userKey)
	{
		copy(userKey, userKey + 16, key.begin());
	}

	double EncryptWithTiming(const uint8_t* input, uint8_t* output, size_t length)
	{
		if (length % 16 != 0)
		{
			throw runtime_error("Input length must be multiple of 16 bytes for ECB mode");
		}

		// 输出密钥
		cout << "Key: ";
		for (size_t i = 0; i < key.size(); ++i)
		{
			cout << hex << setw(2) << setfill('0') << static_cast<int>(key[i]);
		}
		cout << dec << endl;

		vector<u8> input_vec(input, input + length);
		vector<u8> output_vec;

		// Start timing - only encryption process
		auto start = high_resolution_clock::now();

		if (!LargeFileAESEncryptor::encrypt_ecb_large(input_vec, key, output_vec))
		{
			throw runtime_error("Encryption failed");
		}

		// End timing
		auto end = high_resolution_clock::now();
		auto duration = duration_cast<microseconds>(end - start);

		copy(output_vec.begin(), output_vec.end(), output);

		return duration.count() / 1000.0; // Return time in milliseconds
	}

	vector<uint8_t> GetKey() const
	{
		return vector<uint8_t>(key.begin(), key.end());
	}
};

void RunMultiFileEncryption()
{
	try
	{
		cout << "Please input the names of files >>>";

		string inputLine;
		getline(cin, inputLine);

		if (inputLine.empty())
		{
			cout << "No files specified." << endl;
			return;
		}

		vector<string> filenames = BitSlicedAESUtils::SplitString(inputLine);
		vector<double> encryptionTimes;

		cout << "File\t\tTime(ms)" << endl;
		cout << "--------------------------" << endl;

		// Create output directories
		BitSlicedAESUtils::CreateDirectory("ciphertext");
		BitSlicedAESUtils::CreateDirectory("key");

		for (size_t i = 0; i < filenames.size(); ++i)
		{
			try
			{
				// Generate unique random key for each file
				uint8_t key[16];
				BitSlicedAESUtils::GenerateRandomBytes(key, 16);

				// Read and pad file
				vector<uint8_t> plaintext = BitSlicedAESUtils::ReadFile(filenames[i]);
				vector<uint8_t> padded_plaintext = BitSlicedAESUtils::PKCS7Padding(plaintext);

				// Create AES instance and encrypt (timing only this part)
				BitSlicedAES128_ECB_Large aes(key);
				vector<uint8_t> ciphertext(padded_plaintext.size());

				double encryptionTime = aes.EncryptWithTiming(
					padded_plaintext.data(),
					ciphertext.data(),
					padded_plaintext.size()
				);

				encryptionTimes.push_back(encryptionTime);

				// Output encryption time only
				string fileName = BitSlicedAESUtils::GetFileName(filenames[i]);
				cout << fileName << "\t"
					<< fixed << setprecision(2) << encryptionTime << " ms" << endl;

				// Save ciphertext and key (not timed)
				string ciphertextFile = "ciphertext/encrypted_" + fileName + ".bin";
				string keyFile = "key/" + fileName + ".key";

				BitSlicedAESUtils::WriteFile(ciphertextFile, ciphertext);
				BitSlicedAESUtils::WriteFile(keyFile, aes.GetKey());
			}
			catch (const exception& e)
			{
				string fileName = BitSlicedAESUtils::GetFileName(filenames[i]);
				cout << fileName << "\tFAILED: " << e.what() << endl;
				encryptionTimes.push_back(0.0);
			}
		}

		// Calculate average time
		if (!encryptionTimes.empty())
		{
			double totalTime = 0.0;
			int validCount = 0;

			for (double time : encryptionTimes)
			{
				if (time > 0)
				{
					totalTime += time;
					validCount++;
				}
			}

			if (validCount > 0)
			{
				double averageTime = totalTime / validCount;
				cout << "\nAverage encryption time: " << fixed << setprecision(2)
					<< averageTime << " ms" << endl;
			}
		}

		cout << "\nEncryption completed." << endl;
		cout << "Ciphertext files saved to: ciphertext/" << endl;
		cout << "Key files saved to: key/" << endl;

	}
	catch (const exception& e)
	{
		cerr << "Error: " << e.what() << endl;
	}
}

int main()
{
	RunMultiFileEncryption();
	return 0;
}